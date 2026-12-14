import type {
  AlexJob,
  AuthSessionState,
  IdentitySnapshot,
} from './identityApi';

export type PersonalAuthState = 'checking' | 'required' | 'ready';

export interface PersonalApiResult<T> {
  ok: boolean;
  status: number;
  data?: T;
  error?: string;
}

export interface PersonalStateDeps {
  fetchAuthSession: () => Promise<PersonalApiResult<AuthSessionState>>;
  fetchIdentitySnapshot: () => Promise<PersonalApiResult<IdentitySnapshot>>;
  fetchJobsList: () => Promise<PersonalApiResult<{ jobs: AlexJob[]; reconciled_on_boot: number }>>;
  setAuthState: (next: PersonalAuthState) => void;
  setCsrfToken: (token: string | undefined) => void;
  setIdentitySnap: (snap: IdentitySnapshot) => void;
  setJobs: (jobs: AlexJob[] | ((prev: AlexJob[]) => AlexJob[])) => void;
  setReconciledOnBoot: (count: number) => void;
  scheduleRetry?: (fn: () => void, delayMs: number) => number;
  clearRetry?: (handle: number) => void;
  retryDelayMs?: number;
}

export interface PersonalStateCoordinator {
  loadPersonalState: () => Promise<void>;
  refreshJobs: () => Promise<'ok' | 'unauth' | 'stale'>;
  onSseSnapshot: (snap: { jobs: AlexJob[]; reconciled_on_boot: number }) => void;
  onSseEvent: (job: AlexJob) => void;
  onAuthenticated: (nextCsrf: string | undefined) => void;
  dispose: () => void;
}

/**
 * Race-safe coordinator for RFC 0007 owner auth boot, HTTP jobs refresh, and SSE updates.
 *
 * Invariants:
 * - Any HTTP 401 within the active auth epoch immediately transitions authState -> 'required'
 *   and invalidates in-flight boot loads so a superseded boot can never flip 'required' -> 'ready'.
 * - Any newer SSE snapshot/event or newer HTTP refresh increments jobsWriteGen so a delayed HTTP
 *   response can never overwrite fresher jobs state.
 * - Unmount (`dispose`) and fresh sign-in (`onAuthenticated`) advance authGen/loadGen/jobsWriteGen
 *   so stale pre-login or StrictMode-unmounted requests become no-ops.
 */
export function createPersonalStateCoordinator(
  deps: PersonalStateDeps,
): PersonalStateCoordinator {
  let authGen = 0;
  let loadGen = 0;
  let jobsWriteGen = 0;
  let retryHandle: number | null = null;

  const cancelRetry = () => {
    if (retryHandle !== null) {
      deps.clearRetry?.(retryHandle);
      retryHandle = null;
    }
  };

  const refreshJobs = async (): Promise<'ok' | 'unauth' | 'stale'> => {
    const myAuthGen = authGen;
    const myJobsGen = ++jobsWriteGen;
    const jRes = await deps.fetchJobsList();
    if (jRes.status === 401) {
      if (myAuthGen === authGen) {
        loadGen += 1;
        cancelRetry();
        deps.setAuthState('required');
      }
      return 'unauth';
    }
    if (myAuthGen !== authGen || myJobsGen !== jobsWriteGen) {
      return 'stale';
    }
    if (jRes.ok && jRes.data) {
      deps.setJobs(jRes.data.jobs);
      deps.setReconciledOnBoot(jRes.data.reconciled_on_boot);
    }
    return 'ok';
  };

  const loadPersonalState = async (): Promise<void> => {
    const myAuthGen = authGen;
    const myGen = ++loadGen;
    cancelRetry();

    const sess = await deps.fetchAuthSession();
    if (myAuthGen !== authGen || myGen !== loadGen) return;
    if (sess.ok && sess.data?.authenticated) {
      deps.setCsrfToken(sess.data.csrf_token);
    }

    const idRes = await deps.fetchIdentitySnapshot();
    if (myAuthGen !== authGen || myGen !== loadGen) return;
    if (idRes.status === 401) {
      loadGen += 1;
      deps.setAuthState('required');
      return;
    }
    if (!idRes.ok || !idRes.data) {
      // Transient 5xx/network failure: retry automatically instead of stranding in 'checking'.
      if ((idRes.status === 0 || idRes.status >= 500) && deps.scheduleRetry) {
        retryHandle = deps.scheduleRetry(() => {
          retryHandle = null;
          if (myAuthGen === authGen && myGen === loadGen) {
            void loadPersonalState();
          }
        }, deps.retryDelayMs ?? 4000);
      }
      return;
    }
    deps.setIdentitySnap(idRes.data);

    const jobsStatus = await refreshJobs();
    if (myAuthGen !== authGen || myGen !== loadGen || jobsStatus === 'unauth') {
      return;
    }
    deps.setAuthState('ready');
  };

  const onSseSnapshot = (snap: { jobs: AlexJob[]; reconciled_on_boot: number }) => {
    jobsWriteGen += 1;
    deps.setJobs(snap.jobs);
    deps.setReconciledOnBoot(snap.reconciled_on_boot);
  };

  const onSseEvent = (job: AlexJob) => {
    jobsWriteGen += 1;
    deps.setJobs((prev) => {
      const idx = prev.findIndex((j) => j.id === job.id);
      if (idx === -1) return [job, ...prev];
      const next = prev.slice();
      next[idx] = job;
      return next;
    });
  };

  const onAuthenticated = (nextCsrf: string | undefined) => {
    authGen += 1;
    loadGen += 1;
    jobsWriteGen += 1;
    cancelRetry();
    deps.setCsrfToken(nextCsrf);
    deps.setAuthState('checking');
    void loadPersonalState();
  };

  const dispose = () => {
    authGen += 1;
    loadGen += 1;
    jobsWriteGen += 1;
    cancelRetry();
  };

  return {
    loadPersonalState,
    refreshJobs,
    onSseSnapshot,
    onSseEvent,
    onAuthenticated,
    dispose,
  };
}
