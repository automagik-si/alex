import { useCallback, useEffect, useRef, useState, type FormEvent } from 'react';
import { createPortal } from 'react-dom';
import {
  cancelAlexJob,
  delegateCodingTask,
  discoverCodingAgentModels,
  fetchCodingAgents,
  installCodingAgent,
  startCodingAgentLogin,
  type AgentStatus,
  type AlexJob,
  type CodingAgentId,
} from '../lib/identityApi';
import { CloseIcon } from './icons';
import { TerminalPane } from './TerminalPane';

interface JobsDrawerProps {
  open: boolean;
  jobs: AlexJob[];
  sseConnected: boolean;
  reconciledOnBoot: number;
  csrfToken?: string;
  onClose: () => void;
  onRefreshJobs: () => void;
}

const KIND_LABELS: Record<AlexJob['kind'], string> = {
  'agent.install': 'Agent Setup',
  'pet.studio': 'Pet Studio',
  'voice.train': 'Voice LoRA',
  'code.delegate': 'Code Delegate',
  'simworld.eval': 'SimWorld Eval',
};

export function JobsDrawer({
  open,
  jobs,
  sseConnected,
  reconciledOnBoot,
  csrfToken,
  onClose,
  onRefreshJobs,
}: JobsDrawerProps) {
  const [tab, setTab] = useState<'jobs' | 'delegate'>('jobs');
  const [agents, setAgents] = useState<AgentStatus[]>([]);
  const [delegationOn, setDelegationOn] = useState<boolean>(false);
  const [selectedAgent, setSelectedAgent] = useState<CodingAgentId>('codex');
  const [selectedModel, setSelectedModel] = useState<string>('');
  const [selectedEffort, setSelectedEffort] = useState<string>('');
  const [prompt, setPrompt] = useState<string>('');
  const [busyAction, setBusyAction] = useState<string | null>(null);
  const [notice, setNotice] = useState<string>('');
  const [watching, setWatching] = useState<{
    targetId: string;
    title: string;
    authMode: boolean;
    agentId?: CodingAgentId;
  } | null>(null);
  const openRef = useRef<boolean>(open);
  openRef.current = open;
  const openGenRef = useRef<number>(0);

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
      setWatching(null);
    }
  }, [open]);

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
    void loadAgents();
    const onKey = (e: KeyboardEvent) => {
      if (e.key !== 'Escape') return;
      // Preserve Escape for interactive CLI apps inside xterm.js!
      if (e.target instanceof Element && e.target.closest('.rfc7-xterm-host')) {
        return;
      }
      onClose();
    };
    document.addEventListener('keydown', onKey);
    return () => document.removeEventListener('keydown', onKey);
  }, [open, onClose, loadAgents]);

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

  const activeJobs = jobs.filter((j) => j.status === 'queued' || j.status === 'running');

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

        {notice && <div className="rfc7-notice" role="status">{notice}</div>}

        <div className={open && watching ? 'rfc7-drawer-split' : 'rfc7-drawer-body'}>
          <div className="rfc7-drawer-col">
            {tab === 'jobs' ? (
              <div className="rfc7-jobs-list">
                {reconciledOnBoot > 0 && (
                  <p className="rfc7-muted-note">
                    {reconciledOnBoot} interrupted task(s) reconciled cleanly on server boot.
                  </p>
                )}
                {jobs.length === 0 ? (
                  <div className="rfc7-empty">
                    <p>No background jobs yet.</p>
                    <span>
                      Custom pets, VoxCPM2 voice adapters, agent installs, and live coding tasks
                      appear here.
                    </span>
                  </div>
                ) : (
                  jobs.map((job) => {
                    const active = job.status === 'queued' || job.status === 'running';
                    const authMode = Boolean(job.metadata && job.metadata['auth_mode'] === true);
                    const agentRaw = job.metadata?.['agent'];
                    const agentId =
                      agentRaw === 'claude' || agentRaw === 'codex' || agentRaw === 'agy'
                        ? agentRaw
                        : undefined;
                    return (
                      <article key={job.id} className="rfc7-job-card" data-status={job.status}>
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
