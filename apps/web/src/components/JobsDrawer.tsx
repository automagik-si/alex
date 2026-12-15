import { useCallback, useEffect, useRef, useState, type FormEvent } from 'react';
import { createPortal } from 'react-dom';
import {
  applyFlightEvent,
  applyFlightSnapshot,
  createDiagnosticsState,
  fetchFlightRecorder,
  markDiagnosticsDisconnected,
  recoverDiagnosticsAfterDisconnect,
  subscribeFlightRecorderEvents,
  triggerDiagnoseRun,
  type DiagnosticsStoreState,
} from '../lib/diagnoseApi';
import {
  cancelAlexJob,
  delegateCodingTask,
  discoverCodingAgentModels,
  fetchAlexJob,
  fetchCodingAgents,
  installCodingAgent,
  startCodingAgentLogin,
  type AgentStatus,
  type AlexJob,
  type CodingAgentId,
} from '../lib/identityApi';
import { DiagnosticRunCard } from './diagnostics/DiagnosticRunCard';
import { DiagnosticWaterfallCard } from './diagnostics/DiagnosticWaterfallCard';
import { GitHubIssueCard } from './diagnostics/GitHubIssueCard';
import { CloseIcon } from './icons';
import { TerminalPane } from './TerminalPane';

interface JobsDrawerProps {
  open: boolean;
  jobs: AlexJob[];
  sseConnected: boolean;
  reconciledOnBoot: number;
  csrfToken?: string;
  /** Optional job_id to focus & highlight when opened from a workflow activity pill. */
  focusedJobId?: string | null;
  onClose: () => void;
  onRefreshJobs: () => void;
}

const KIND_LABELS: Record<AlexJob['kind'], string> = {
  'agent.install': 'Agent Setup',
  'pet.studio': 'Pet Studio',
  'voice.train': 'Voice LoRA',
  'code.delegate': 'Code Delegate',
  'simworld.eval': 'SimWorld Eval',
  'diagnose.incident': 'Self-Diagnose',
};

export interface FlightAuthState {
  authorized: boolean;
  revoked: boolean;
  reqGen: number;
}

export function createInitialFlightAuthState(): FlightAuthState {
  return { authorized: false, revoked: false, reqGen: 0 };
}

/**
 * Pure state transition for `fetchFlightRecorder()` responses & SSE snapshots:
 * - Auth revocations (`401`/`403`) ALWAYS win over `reqGen` staleness (gated only on drawer-open
 *   cancellation) so an SSE snapshot race can never swallow a revoked session!
 * - Diagnostic cards/PTYs stay hidden until `authorized === true` is confirmed.
 */
export function applyFlightFetchAuthTransition(
  prev: FlightAuthState,
  reqGen: number,
  res: { ok: boolean; status?: number; hasData: boolean },
): { next: FlightAuthState; action: 'revoke' | 'apply' | 'ignore' } {
  if (res.status === 401 || res.status === 403) {
    return {
      next: { authorized: false, revoked: true, reqGen: prev.reqGen + 1 },
      action: 'revoke',
    };
  }
  if (prev.revoked || reqGen !== prev.reqGen) {
    return { next: prev, action: 'ignore' };
  }
  if (res.ok && res.hasData) {
    return {
      next: { authorized: true, revoked: false, reqGen: prev.reqGen },
      action: 'apply',
    };
  }
  return { next: prev, action: 'ignore' };
}

export function applyFlightSseSnapshotAuthTransition(prev: FlightAuthState): {
  next: FlightAuthState;
  accepted: boolean;
} {
  if (prev.revoked) {
    return { next: prev, accepted: false };
  }
  return {
    next: { authorized: true, revoked: false, reqGen: prev.reqGen + 1 },
    accepted: true,
  };
}

export function JobsDrawer({
  open,
  jobs,
  sseConnected,
  reconciledOnBoot,
  csrfToken,
  focusedJobId = null,
  onClose,
  onRefreshJobs,
}: JobsDrawerProps) {
  const [tab, setTab] = useState<'jobs' | 'diagnostics' | 'delegate'>('jobs');
  const [diagState, setDiagState] = useState<DiagnosticsStoreState>(() => createDiagnosticsState());
  const [diagAuthorized, setDiagAuthorized] = useState<boolean>(false);
  const [diagAuthRevoked, setDiagAuthRevoked] = useState<boolean>(false);
  const [agents, setAgents] = useState<AgentStatus[]>([]);
  const [delegationOn, setDelegationOn] = useState<boolean>(false);
  const [selectedAgent, setSelectedAgent] = useState<CodingAgentId>('codex');
  const [selectedModel, setSelectedModel] = useState<string>('');
  const [selectedEffort, setSelectedEffort] = useState<string>('');
  const [prompt, setPrompt] = useState<string>('');
  const [busyAction, setBusyAction] = useState<string | null>(null);
  const [notice, setNotice] = useState<string>('');
  const [diagAuthNotice, setDiagAuthNotice] = useState<string>('');
  const [fetchedFocusedJob, setFetchedFocusedJob] = useState<AlexJob | null>(null);
  const [focusedJobError, setFocusedJobError] = useState<string | null>(null);
  const [watching, setWatching] = useState<{
    targetId: string;
    title: string;
    authMode: boolean;
    observeOnly?: boolean;
    agentId?: CodingAgentId;
  } | null>(null);
  const openRef = useRef<boolean>(open);
  openRef.current = open;
  const openGenRef = useRef<number>(0);
  const onCloseRef = useRef(onClose);
  onCloseRef.current = onClose;
  const flightReqGenRef = useRef<number>(0);
  const autoOpenedFocusRef = useRef<string | null>(null);

  const loadAgents = useCallback(async () => {
    const res = await fetchCodingAgents();
    if (res.ok && res.data) {
      setAgents(res.data.agents);
    }
  }, []);

  // Detach any live terminal inspector immediately when the drawer closes and invalidate any
  // in-flight login/delegation requests so reopening always starts fresh in read-only observe mode.
  useEffect(() => {
    if (!open) {
      openGenRef.current += 1;
      autoOpenedFocusRef.current = null;
      setWatching(null);
      setDiagAuthorized(false);
      setFetchedFocusedJob(null);
      setFocusedJobError(null);
    } else if (focusedJobId) {
      setTab('jobs');
    }
  }, [open, focusedJobId]);

  // Resolve `focusedJobId` when opened from an inline workflow activity pill: use cached job if
  // present, otherwise fetch `GET /_alex/jobs/:id`, and auto-open its live terminal inspector when
  // an active terminal session is attached!
  const cachedFocusedJob = focusedJobId
    ? (jobs.find((j) => j.id === focusedJobId) ?? null)
    : null;
  const resolvedFocusedJob =
    cachedFocusedJob ??
    (fetchedFocusedJob && fetchedFocusedJob.id === focusedJobId ? fetchedFocusedJob : null);

  useEffect(() => {
    if (!open || !focusedJobId) return;
    let cancelled = false;
    setFocusedJobError(null);

    const openInspectorForJob = (job: AlexJob) => {
      const isDiagnose = job.kind === 'diagnose.incident';
      // Never auto-open a `diagnose.incident` inspector/terminal while diagnostics auth is
      // unverified or revoked; leave `autoOpenedFocusRef` unset so once auth verifies, it opens.
      if (isDiagnose && (!diagAuthorized || diagAuthRevoked)) {
        return;
      }
      const focusKey = `${openGenRef.current}:${job.id}`;
      // Auto-open inspector/terminal AT MOST ONCE per drawer-open + focusedJobId so subsequent
      // SSE updates to `jobs` never reopen a dismissed terminal or reset the user's active tab!
      if (autoOpenedFocusRef.current === focusKey) {
        return;
      }
      autoOpenedFocusRef.current = focusKey;
      const active = job.status === 'queued' || job.status === 'running';
      if (active && job.terminal_id) {
        const authMode = isDiagnose
          ? false
          : Boolean(job.metadata && job.metadata['auth_mode'] === true);
        const agentRaw = job.metadata?.['agent'];
        const agentId =
          agentRaw === 'claude' || agentRaw === 'codex' || agentRaw === 'agy'
            ? agentRaw
            : undefined;
        setWatching({
          targetId: job.id,
          title: job.title,
          authMode,
          observeOnly: isDiagnose,
          agentId,
        });
      }
    };

    if (cachedFocusedJob) {
      openInspectorForJob(cachedFocusedJob);
      return;
    }

    void fetchAlexJob(focusedJobId).then((res) => {
      if (cancelled) return;
      if (res.ok && res.data?.job) {
        setFetchedFocusedJob(res.data.job);
        openInspectorForJob(res.data.job);
      } else {
        setFocusedJobError(res.error ?? `Job ${focusedJobId} could not be loaded.`);
      }
    });
    return () => {
      cancelled = true;
    };
  }, [open, focusedJobId, cachedFocusedJob, diagAuthorized, diagAuthRevoked]);

  // Refresh coding-agent install/sign-in status automatically when an agent.install job finishes.
  const succeededAgentJobs = jobs.filter(
    (j) => j.kind === 'agent.install' && j.status === 'succeeded',
  ).length;
  useEffect(() => {
    if (open && succeededAgentJobs > 0) {
      void loadAgents();
    }
  }, [open, succeededAgentJobs, loadAgents]);

  useEffect(() => {
    if (!open) return;
    let cancelled = false;
    let authState: FlightAuthState = createInitialFlightAuthState();
    let unsubFlight = () => {};
    setDiagAuthorized(false);
    setDiagAuthRevoked(false);
    setDiagAuthNotice('');

    const syncFlightSnapshot = () => {
      const reqGen = authState.reqGen + 1;
      authState = { ...authState, reqGen };
      flightReqGenRef.current = reqGen;
      return fetchFlightRecorder().then((res) => {
        if (cancelled) return;
        // Handle 401/403 revocation BEFORE `reqGen` staleness so an interleaved SSE snapshot
        // bumping `reqGen` can NEVER swallow an auth-revocation response!
        const transition = applyFlightFetchAuthTransition(authState, reqGen, {
          ok: res.ok,
          status: res.status,
          hasData: Boolean(res.data),
        });
        authState = transition.next;
        flightReqGenRef.current = authState.reqGen;
        if (transition.action === 'revoke') {
          unsubFlight();
          unsubFlight = () => {};
          setDiagAuthorized(false);
          setDiagAuthRevoked(true);
          setDiagState(createDiagnosticsState());
          setWatching(null);
          setDiagAuthNotice(res.error ?? 'Session unauthorized for diagnostics stream.');
          return;
        }
        if (transition.action === 'apply' && res.data) {
          setDiagAuthorized(true);
          setDiagAuthNotice('');
          setDiagState((prev) => applyFlightSnapshot(prev, res.data!));
        }
      });
    };

    void loadAgents();
    void syncFlightSnapshot();
    unsubFlight = subscribeFlightRecorderEvents({
      onSnapshot: (snap) => {
        if (cancelled) return;
        const t = applyFlightSseSnapshotAuthTransition(authState);
        if (!t.accepted) return;
        authState = t.next;
        flightReqGenRef.current = authState.reqGen;
        setDiagAuthorized(true);
        setDiagAuthNotice('');
        setDiagState((prev) => recoverDiagnosticsAfterDisconnect(prev, snap, null));
      },
      onEvent: (ev) => {
        if (cancelled || authState.revoked) return;
        setDiagState((prev) => applyFlightEvent(prev, ev));
        // Re-sync snapshot on BOTH `fault.detected` and `fault.late` because `flight_recorder.rs`
        // broadcasts incident events (not `voice.turn`) so newly faulting turns stay visible live!
        if (ev.event === 'fault.detected' || ev.event === 'fault.late') {
          void syncFlightSnapshot();
        }
      },
      onConnectionChange: (live) => {
        if (cancelled || authState.revoked) return;
        if (!live) {
          setDiagState((prev) => markDiagnosticsDisconnected(prev));
          void syncFlightSnapshot();
        } else {
          setDiagState((prev) => ({ ...prev, connected: true }));
        }
      },
    });
    const onKey = (e: KeyboardEvent) => {
      if (e.key !== 'Escape') return;
      // Preserve Escape for interactive CLI apps inside xterm.js!
      if (e.target instanceof Element && e.target.closest('.rfc7-xterm-host')) {
        return;
      }
      onCloseRef.current();
    };
    document.addEventListener('keydown', onKey);
    return () => {
      cancelled = true;
      flightReqGenRef.current += 1;
      unsubFlight();
      document.removeEventListener('keydown', onKey);
    };
  }, [open, loadAgents]);

  const activeAgentObj = agents.find((a) => a.id === selectedAgent);
  const activeModels = activeAgentObj?.models ?? [];
  const activeEfforts =
    activeModels.find((m) => m.id === selectedModel)?.efforts ?? [];

  const handleCancel = async (jobId: string) => {
    setBusyAction(`cancel:${jobId}`);
    const res = await cancelAlexJob(jobId, csrfToken);
    setBusyAction(null);
    if (!res.ok) setNotice(res.error ?? 'Cancel failed');
    else onRefreshJobs();
  };

  const handleInstall = async (agent: CodingAgentId) => {
    setBusyAction(`install:${agent}`);
    setNotice('');
    const res = await installCodingAgent(agent, csrfToken);
    setBusyAction(null);
    if (res.ok) {
      setTab('jobs');
      setNotice(`Install queued for ${agent} (tracking measured stages live).`);
      onRefreshJobs();
    } else {
      setNotice(res.error ?? 'Install failed');
    }
  };

  const handleLogin = async (agent: CodingAgentId) => {
    const myGen = openGenRef.current;
    setBusyAction(`login:${agent}`);
    setNotice('');
    const res = await startCodingAgentLogin(agent, csrfToken);
    setBusyAction(null);
    if (res.ok && res.data) {
      if (openRef.current && myGen === openGenRef.current) {
        setWatching({
          targetId: res.data.job.id,
          title: `Sign in · ${agent}`,
          authMode: true,
          agentId: agent,
        });
      }
      onRefreshJobs();
    } else {
      setNotice(res.error ?? 'Login terminal failed');
    }
  };

  const handleDiscover = async (agent: CodingAgentId) => {
    setBusyAction(`discover:${agent}`);
    setNotice('');
    const res = await discoverCodingAgentModels(agent, csrfToken);
    setBusyAction(null);
    if (res.ok) {
      await loadAgents();
      setNotice(
        res.data && res.data.models.length > 0
          ? `Discovered ${res.data.models.length} model(s) from ${agent}.`
          : `No models returned yet (sign in to ${agent} first, or use native CLI controls).`,
      );
    } else {
      setNotice(res.error ?? 'Discovery failed');
    }
  };

  const handleDelegate = async (e: FormEvent) => {
    e.preventDefault();
    if (!delegationOn || !prompt.trim()) return;
    const myGen = openGenRef.current;
    setBusyAction('delegate');
    setNotice('');
    const res = await delegateCodingTask(
      selectedAgent,
      {
        prompt: prompt.trim(),
        model: selectedModel || undefined,
        effort: selectedEffort || undefined,
      },
      csrfToken,
    );
    setBusyAction(null);
    if (res.ok && res.data) {
      setPrompt('');
      if (openRef.current && myGen === openGenRef.current) {
        setWatching({
          targetId: res.data.job.id,
          title: res.data.job.title,
          authMode: false,
          agentId: selectedAgent,
        });
      }
      setTab('jobs');
      onRefreshJobs();
    } else {
      setNotice(res.error ?? 'Delegation failed');
    }
  };

  const handleRunDeepDiagnosis = async (incidentId?: string) => {
    setBusyAction(`diagnose:${incidentId ?? 'latest'}`);
    setNotice('');
    const res = await triggerDiagnoseRun(incidentId, csrfToken);
    setBusyAction(null);
    if (res.ok) {
      setTab('diagnostics');
      setNotice('Diagnostic workflow triggered inside read-only sandbox.');
      onRefreshJobs();
    } else {
      setNotice(res.error ?? 'Could not start diagnostic workflow.');
    }
  };

  const activeJobs = jobs.filter((j) => j.status === 'queued' || j.status === 'running');
  const diagnoseJobs = jobs.filter((j) => j.kind === 'diagnose.incident');

  if (!open) {
    return null;
  }

  return createPortal(
    <>
      <div
        className={open ? 'rfc7-veil is-open' : 'rfc7-veil'}
        aria-hidden={!open}
        onClick={onClose}
      />
      <aside
        id="rfc-jobs-drawer"
        className={open ? 'rfc7-drawer is-open' : 'rfc7-drawer'}
        data-wide={open && watching ? '1' : undefined}
        aria-label="Jobs and coding agent delegation"
        inert={!open}
      >
        <header className="rfc7-drawer-head">
          <div className="rfc7-drawer-title">
            <h2>Jobs &amp; Delegation</h2>
            <span className="rfc7-sse-pill" data-live={sseConnected ? 'true' : 'false'}>
              {sseConnected ? 'SSE Live' : 'Polling'}
            </span>
          </div>
          <div className="rfc7-tab-bar" role="tablist">
            <button
              type="button"
              role="tab"
              aria-selected={tab === 'jobs'}
              className={tab === 'jobs' ? 'rfc7-tab is-active' : 'rfc7-tab'}
              onClick={() => setTab('jobs')}
            >
              Jobs ({activeJobs.length})
            </button>
            <button
              type="button"
              role="tab"
              aria-selected={tab === 'diagnostics'}
              className={tab === 'diagnostics' ? 'rfc7-tab is-active' : 'rfc7-tab'}
              onClick={() => setTab('diagnostics')}
            >
              Diagnostics ({diagState.voiceTurns.length + diagnoseJobs.length})
            </button>
            <button
              type="button"
              role="tab"
              aria-selected={tab === 'delegate'}
              className={tab === 'delegate' ? 'rfc7-tab is-active' : 'rfc7-tab'}
              onClick={() => setTab('delegate')}
            >
              Coding Agents
            </button>
          </div>
          <button
            type="button"
            className="rfc7-icon-btn"
            aria-label="Close jobs drawer"
            onClick={onClose}
          >
            <CloseIcon size={16} />
          </button>
        </header>

        {(diagAuthNotice || notice) && (
          <div className="rfc7-notice" role="status">
            {diagAuthNotice || notice}
          </div>
        )}

        <div className={open && watching ? 'rfc7-drawer-split' : 'rfc7-drawer-body'}>
          <div className="rfc7-drawer-col">
            {tab === 'jobs' ? (
              <div className="rfc7-jobs-list">
                {reconciledOnBoot > 0 && (
                  <p className="rfc7-muted-note">
                    {reconciledOnBoot} interrupted task(s) reconciled cleanly on server boot.
                  </p>
                )}
                {focusedJobId &&
                  resolvedFocusedJob &&
                  (resolvedFocusedJob.kind !== 'diagnose.incident' ||
                    (diagAuthorized && !diagAuthRevoked)) && (
                  <article
                    className="rfc7-job-card rfc7-job-inspector"
                    data-status={resolvedFocusedJob.status}
                    data-focused-job="1"
                    aria-label={`Focused job inspector ${resolvedFocusedJob.title}`}
                  >
                    <div className="rfc7-job-top">
                      <span className="rfc7-kind-pill">
                        {KIND_LABELS[resolvedFocusedJob.kind] ?? resolvedFocusedJob.kind}
                      </span>
                      <span className="rfc7-status-pill" data-status={resolvedFocusedJob.status}>
                        {resolvedFocusedJob.status}
                      </span>
                    </div>
                    <h3>{resolvedFocusedJob.title}</h3>
                    <p className="rfc7-muted-note">Inspecting job {resolvedFocusedJob.id}</p>
                    {resolvedFocusedJob.stage && (
                      <p className="rfc7-job-stage">{resolvedFocusedJob.stage}</p>
                    )}
                    {resolvedFocusedJob.error && (
                      <p className="rfc7-job-err">{resolvedFocusedJob.error}</p>
                    )}
                    <div className="rfc7-job-actions">
                      {(resolvedFocusedJob.status === 'queued' ||
                        resolvedFocusedJob.status === 'running') &&
                        resolvedFocusedJob.terminal_id && (
                          <button
                            type="button"
                            className="rfc7-btn-gold"
                            onClick={() => {
                              const isDiag = resolvedFocusedJob.kind === 'diagnose.incident';
                              setWatching({
                                targetId: resolvedFocusedJob.id,
                                title: resolvedFocusedJob.title,
                                authMode: isDiag
                                  ? false
                                  : Boolean(resolvedFocusedJob.metadata?.['auth_mode'] === true),
                                observeOnly: isDiag,
                              });
                            }}
                          >
                            {resolvedFocusedJob.kind === 'diagnose.incident'
                              ? 'Observe Live'
                              : 'Watch Live'}
                          </button>
                        )}
                      {(resolvedFocusedJob.status === 'queued' ||
                        resolvedFocusedJob.status === 'running') && (
                        <button
                          type="button"
                          className="rfc7-btn-ghost"
                          disabled={busyAction === `cancel:${resolvedFocusedJob.id}`}
                          onClick={() => handleCancel(resolvedFocusedJob.id)}
                        >
                          Cancel
                        </button>
                      )}
                    </div>
                  </article>
                )}
                {focusedJobId && !resolvedFocusedJob && focusedJobError && (
                  <div className="rfc7-notice" role="status">
                    {focusedJobError}
                  </div>
                )}
                {jobs.length === 0 && !resolvedFocusedJob ? (
                  <div className="rfc7-empty">
                    <p>No background jobs yet.</p>
                    <span>
                      Custom pets, VoxCPM2 voice adapters, agent installs, and live coding tasks
                      appear here.
                    </span>
                  </div>
                ) : (
                  jobs.map((job) => {
                    if (job.kind === 'diagnose.incident') {
                      if (!diagAuthorized || diagAuthRevoked) {
                        return null;
                      }
                      const showIssueCard = Boolean(
                        job.metadata &&
                          (job.metadata['outcome'] === 'awaiting_approval' ||
                            job.metadata['issue_number'] != null ||
                            job.metadata['local_report_path'] != null ||
                            job.metadata['outcome'] === 'privacy_blocked' ||
                            job.metadata['outcome'] === 'publish_failed' ||
                            job.metadata['outcome'] === 'approval_expired'),
                      );
                      return (
                        <div key={job.id} className="diag-stack">
                          <DiagnosticRunCard
                            job={job}
                            csrfToken={csrfToken}
                            cancelBusy={busyAction === `cancel:${job.id}`}
                            hideEmbeddedTerminal={watching?.targetId === job.id}
                            onCancel={(id) => void handleCancel(id)}
                            onOpenSplitTerminal={(j) =>
                              setWatching({
                                targetId: j.id,
                                title: j.title,
                                authMode: false,
                                observeOnly: true,
                              })
                            }
                          />
                          {showIssueCard && (
                            <GitHubIssueCard
                              job={job}
                              csrfToken={csrfToken}
                              onApproved={() => onRefreshJobs()}
                            />
                          )}
                        </div>
                      );
                    }
                    const active = job.status === 'queued' || job.status === 'running';
                    const authMode = Boolean(job.metadata && job.metadata['auth_mode'] === true);
                    const agentRaw = job.metadata?.['agent'];
                    const agentId =
                      agentRaw === 'claude' || agentRaw === 'codex' || agentRaw === 'agy'
                        ? agentRaw
                        : undefined;
                    return (
                      <article
                        key={job.id}
                        className="rfc7-job-card"
                        data-status={job.status}
                        data-focused-job={focusedJobId === job.id ? '1' : undefined}
                      >
                        <div className="rfc7-job-top">
                          <span className="rfc7-kind-pill">{KIND_LABELS[job.kind]}</span>
                          <span className="rfc7-status-pill" data-status={job.status}>
                            {job.status}
                          </span>
                        </div>
                        <h3>{job.title}</h3>
                        {job.stage && <p className="rfc7-job-stage">{job.stage}</p>}
                        {typeof job.progress_pct === 'number' && (
                          <div className="rfc7-progress" aria-label={`Progress ${job.progress_pct}%`}>
                            <div
                              className="rfc7-progress-fill"
                              style={{ width: `${Math.min(100, Math.max(0, job.progress_pct))}%` }}
                            />
                          </div>
                        )}
                        {job.error && <p className="rfc7-job-err">{job.error}</p>}
                        <div className="rfc7-job-actions">
                          {active && job.terminal_id && (
                            <button
                              type="button"
                              className="rfc7-btn-gold"
                              onClick={() =>
                                setWatching({
                                  targetId: job.id,
                                  title: job.title,
                                  authMode,
                                  agentId,
                                })
                              }
                            >
                              Watch Live
                            </button>
                          )}
                          {active && (
                            <button
                              type="button"
                              className="rfc7-btn-ghost"
                              disabled={busyAction === `cancel:${job.id}`}
                              onClick={() => handleCancel(job.id)}
                            >
                              Cancel
                            </button>
                          )}
                        </div>
                      </article>
                    );
                  })
                )}
              </div>
            ) : tab === 'diagnostics' ? (
              <div className="diag-stack">
                {diagAuthRevoked ? (
                  <div className="rfc7-empty">
                    <p>Diagnostics session unauthorized.</p>
                    <span>Sign in with an Owner or Operator session to view waterfalls and diagnostic runs.</span>
                  </div>
                ) : !diagAuthorized ? (
                  <div className="rfc7-empty">
                    <p>Verifying diagnostics session…</p>
                    <span>Confirming Owner or Operator authorization before showing diagnostic runs.</span>
                  </div>
                ) : diagState.voiceTurns.length === 0 && diagnoseJobs.length === 0 ? (
                  <div className="rfc7-empty">
                    <p>No diagnostic waterfalls or incidents yet.</p>
                    <span>
                      Voice waterfalls, late playback fault updates, and autonomous self-diagnose
                      runs appear here live.
                    </span>
                  </div>
                ) : (
                  <>
                    {diagState.voiceTurns.map((vt) => {
                      const inc = diagState.incidents.find((i) => i.turn_id === vt.turn_id) ?? null;
                      return (
                        <DiagnosticWaterfallCard
                          key={vt.turn_id}
                          turn={vt}
                          incident={inc}
                          canDiagnose
                          diagnoseBusy={busyAction === `diagnose:${inc?.incident_id ?? 'latest'}`}
                          onRunDeepDiagnosis={(incId) => void handleRunDeepDiagnosis(incId)}
                        />
                      );
                    })}
                    {diagnoseJobs.map((job) => {
                      const showIssueCard = Boolean(
                        job.metadata &&
                          (job.metadata['outcome'] === 'awaiting_approval' ||
                            job.metadata['issue_number'] != null ||
                            job.metadata['local_report_path'] != null ||
                            job.metadata['outcome'] === 'privacy_blocked' ||
                            job.metadata['outcome'] === 'publish_failed' ||
                            job.metadata['outcome'] === 'approval_expired'),
                      );
                      return (
                        <div key={job.id} className="diag-stack">
                          <DiagnosticRunCard
                            job={job}
                            csrfToken={csrfToken}
                            cancelBusy={busyAction === `cancel:${job.id}`}
                            hideEmbeddedTerminal={watching?.targetId === job.id}
                            onCancel={(id) => void handleCancel(id)}
                            onOpenSplitTerminal={(j) =>
                              setWatching({
                                targetId: j.id,
                                title: j.title,
                                authMode: false,
                                observeOnly: true,
                              })
                            }
                          />
                          {showIssueCard && (
                            <GitHubIssueCard
                              job={job}
                              csrfToken={csrfToken}
                              onApproved={() => onRefreshJobs()}
                            />
                          )}
                        </div>
                      );
                    })}
                  </>
                )}
              </div>
            ) : (
              <div className="rfc7-delegate-panel">
                <div className="rfc7-switch-card">
                  <div>
                    <strong>Coding Agent Delegation</strong>
                    <p>
                      {delegationOn
                        ? 'ON — Delegate coding work to an external CLI inside an isolated terminal.'
                        : 'OFF (Default) — Native Alex via Alexandria; zero external CLIs required.'}
                    </p>
                  </div>
                  <button
                    type="button"
                    role="switch"
                    aria-checked={delegationOn}
                    className={delegationOn ? 'rfc7-switch is-on' : 'rfc7-switch'}
                    onClick={() => setDelegationOn((v) => !v)}
                  >
                    <span>{delegationOn ? 'ON' : 'OFF'}</span>
                  </button>
                </div>

                <div className="rfc7-agent-grid">
                  {agents.map((ag) => {
                    const selected = ag.id === selectedAgent;
                    return (
                      <div
                        key={ag.id}
                        className={selected ? 'rfc7-agent-card is-selected' : 'rfc7-agent-card'}
                      >
                        <div className="rfc7-agent-head">
                          <button
                            type="button"
                            className="rfc7-agent-pick"
                            onClick={() => {
                              setSelectedAgent(ag.id);
                              setSelectedModel(ag.models[0]?.id ?? '');
                              setSelectedEffort('');
                            }}
                          >
                            <strong>{ag.display_name}</strong>
                            <span>{ag.installed ? ag.version ?? 'Installed' : 'Not installed'}</span>
                          </button>
                          <span className="rfc7-badge" data-mode={ag.signed_in ? 'control' : 'observe'}>
                            {ag.signed_in ? 'Signed in' : ag.installed ? 'Installed' : 'On-demand'}
                          </span>
                        </div>
                        <div className="rfc7-agent-actions">
                          {!ag.installed && (
                            <button
                              type="button"
                              className="rfc7-btn-gold"
                              disabled={busyAction === `install:${ag.id}`}
                              onClick={() => handleInstall(ag.id)}
                            >
                              Install
                            </button>
                          )}
                          {ag.installed && (
                            <>
                              <button
                                type="button"
                                className="rfc7-btn-ghost"
                                disabled={busyAction === `login:${ag.id}`}
                                onClick={() => handleLogin(ag.id)}
                              >
                                Sign in
                              </button>
                              <button
                                type="button"
                                className="rfc7-btn-ghost"
                                disabled={busyAction === `discover:${ag.id}`}
                                onClick={() => handleDiscover(ag.id)}
                              >
                                Discover models
                              </button>
                            </>
                          )}
                        </div>
                        {ag.native_cli_controls && (
                          <p className="rfc7-muted-note">
                            Uses unmodified native CLI `/model` &amp; effort controls (zero token handling).
                          </p>
                        )}
                      </div>
                    );
                  })}
                </div>

                {delegationOn && (
                  <form className="rfc7-delegate-form" onSubmit={handleDelegate}>
                    <label>
                      <span>Task for {activeAgentObj?.display_name ?? selectedAgent}</span>
                      <textarea
                        rows={4}
                        value={prompt}
                        onChange={(e) => setPrompt(e.target.value)}
                        placeholder="Describe the change to delegate inside /alex/repo…"
                      />
                    </label>
                    {activeModels.length > 0 && (
                      <div className="rfc7-form-row">
                        <label>
                          <span>Model (discovered)</span>
                          <select
                            value={selectedModel}
                            onChange={(e) => {
                              setSelectedModel(e.target.value);
                              setSelectedEffort('');
                            }}
                          >
                            <option value="">CLI default</option>
                            {activeModels.map((m) => (
                              <option key={m.id} value={m.id}>
                                {m.id}
                              </option>
                            ))}
                          </select>
                        </label>
                        {activeEfforts.length > 0 && (
                          <label>
                            <span>Effort</span>
                            <select
                              value={selectedEffort}
                              onChange={(e) => setSelectedEffort(e.target.value)}
                            >
                              <option value="">Default</option>
                              {activeEfforts.map((ef) => (
                                <option key={ef} value={ef}>
                                  {ef}
                                </option>
                              ))}
                            </select>
                          </label>
                        )}
                      </div>
                    )}
                    <button
                      type="submit"
                      className="rfc7-btn-gold"
                      disabled={busyAction === 'delegate' || !prompt.trim() || !activeAgentObj?.installed}
                    >
                      {busyAction === 'delegate' ? 'Launching terminal…' : 'Delegate & Watch Live'}
                    </button>
                  </form>
                )}
              </div>
            )}
          </div>

          {open && watching && (
            <div className="rfc7-drawer-term">
              <TerminalPane
                key={watching.targetId}
                targetId={watching.targetId}
                title={watching.title}
                authMode={watching.authMode}
                observeOnly={watching.observeOnly}
                agentId={watching.agentId}
                csrfToken={csrfToken}
                onClose={() => setWatching(null)}
              />
            </div>
          )}
        </div>
      </aside>
    </>,
    document.body,
  );
}
