#!/usr/bin/env node
import assert from 'node:assert/strict';
import { spawnSync } from 'node:child_process';
import { fileURLToPath } from 'node:url';

if (!process.versions.bun) {
  const res = spawnSync('bun', [fileURLToPath(import.meta.url), ...process.argv.slice(2)], {
    stdio: 'inherit',
  });
  process.exit(res.status ?? 1);
}

const { encodeMonoPcm16Wav } = await import('../src/lib/identityApi.ts');
const { createPersonalStateCoordinator } = await import('../src/lib/personalState.ts');

function deferred() {
  let resolve;
  const promise = new Promise((r) => {
    resolve = r;
  });
  return { promise, resolve };
}

const SAMPLE_IDENTITY = {
  identity: {
    schema: 'alex.identity.v1',
    name: 'Alex',
    tagline: 'Test',
    creator: { handle: 'owner' },
    night: { bg: '#0c0b0a', fg: '#f3eee6', accent: '#c9a96e' },
    day: { bg: '#f8f5ef', fg: '#171512', accent: '#8b6830' },
    orb: ['#c9a96e', '#a85a50'],
    tui: 'amber',
  },
  soul: '# Soul',
  voice: {
    provider: 'openbmb/VoxCPM2',
    base_model_sha: '0'.repeat(40),
    adapter_sha256: null,
    consent_ref: null,
    sample_rate_hz: 48000,
  },
  head_sha: 'abc123',
  commit_count: 1,
  has_custom_pet: false,
};

function makeHarness(overrides = {}) {
  const state = {
    authState: 'checking',
    csrfToken: undefined,
    identitySnap: null,
    jobs: [],
    reconciledOnBoot: 0,
    scheduledRetries: [],
  };
  const coord = createPersonalStateCoordinator({
    fetchAuthSession:
      overrides.fetchAuthSession ??
      (async () => ({ ok: true, status: 200, data: { authenticated: true, csrf_token: 'tok' } })),
    fetchIdentitySnapshot:
      overrides.fetchIdentitySnapshot ??
      (async () => ({ ok: true, status: 200, data: SAMPLE_IDENTITY })),
    fetchJobsList:
      overrides.fetchJobsList ??
      (async () => ({ ok: true, status: 200, data: { jobs: [], reconciled_on_boot: 0 } })),
    setAuthState: (next) => {
      state.authState = next;
    },
    setCsrfToken: (tok) => {
      state.csrfToken = tok;
    },
    setIdentitySnap: (snap) => {
      state.identitySnap = snap;
    },
    setJobs: (next) => {
      state.jobs = typeof next === 'function' ? next(state.jobs) : next;
    },
    setReconciledOnBoot: (n) => {
      state.reconciledOnBoot = n;
    },
    scheduleRetry: (fn, delayMs) => {
      const id = state.scheduledRetries.length + 1;
      state.scheduledRetries.push({ id, fn, delayMs, cleared: false });
      return id;
    },
    clearRetry: (id) => {
      const entry = state.scheduledRetries.find((r) => r.id === id);
      if (entry) entry.cleared = true;
    },
  });
  return { state, coord };
}

// 1) Regression: overlapping boot jobs fetch + drawer refresh 401 -> boot 401 MUST stay 'required'
{
  const bootJobs = deferred();
  const drawerJobs = deferred();
  let calls = 0;
  const { state, coord } = makeHarness({
    fetchJobsList: () => {
      calls += 1;
      return calls === 1 ? bootJobs.promise : drawerJobs.promise;
    },
  });

  const bootPromise = coord.loadPersonalState();
  // Let fetchAuthSession + fetchIdentitySnapshot settle so boot enters fetchJobsList
  await new Promise((r) => setTimeout(r, 0));
  assert.equal(calls, 1);

  const drawerPromise = coord.refreshJobs();
  assert.equal(calls, 2);

  // Drawer receives 401 first
  drawerJobs.resolve({ ok: false, status: 401, error: 'Unauthorized' });
  assert.equal(await drawerPromise, 'unauth');
  assert.equal(state.authState, 'required');

  // Boot then receives 401: must NOT flip authState back to 'ready'
  bootJobs.resolve({ ok: false, status: 401, error: 'Unauthorized' });
  await bootPromise;
  assert.equal(state.authState, 'required');
}

// 2) Regression: overlapping drawer 401 followed by stale boot 200 MUST still stay 'required'
{
  const bootJobs = deferred();
  const drawerJobs = deferred();
  let calls = 0;
  const { state, coord } = makeHarness({
    fetchJobsList: () => {
      calls += 1;
      return calls === 1 ? bootJobs.promise : drawerJobs.promise;
    },
  });

  const bootPromise = coord.loadPersonalState();
  await new Promise((r) => setTimeout(r, 0));
  const drawerPromise = coord.refreshJobs();

  drawerJobs.resolve({ ok: false, status: 401, error: 'Unauthorized' });
  await drawerPromise;
  assert.equal(state.authState, 'required');

  bootJobs.resolve({ ok: true, status: 200, data: { jobs: [], reconciled_on_boot: 0 } });
  await bootPromise;
  assert.equal(state.authState, 'required');
}

// 3) SSE update arriving while HTTP refresh is in-flight is never overwritten by delayed HTTP
{
  const delayedHttp = deferred();
  const { state, coord } = makeHarness({
    fetchJobsList: () => delayedHttp.promise,
  });

  const refreshPromise = coord.refreshJobs();
  coord.onSseEvent({ id: 'j1', kind: 'code.delegate', status: 'succeeded', title: 'Done' });
  assert.equal(state.jobs[0].status, 'succeeded');

  delayedHttp.resolve({
    ok: true,
    status: 200,
    data: {
      jobs: [{ id: 'j1', kind: 'code.delegate', status: 'running', title: 'Stale' }],
      reconciled_on_boot: 1,
    },
  });
  assert.equal(await refreshPromise, 'stale');
  assert.equal(state.jobs[0].status, 'succeeded');
  assert.equal(state.reconciledOnBoot, 0);
}

// 3b) SSE snapshot arriving while HTTP refresh is in-flight preserves both jobs and reconciled_on_boot
{
  const delayedHttp = deferred();
  const { state, coord } = makeHarness({
    fetchJobsList: () => delayedHttp.promise,
  });

  const refreshPromise = coord.refreshJobs();
  coord.onSseSnapshot({
    jobs: [{ id: 'j-snap', kind: 'pet.studio', status: 'succeeded', title: 'Fresh snapshot' }],
    reconciled_on_boot: 3,
  });
  assert.equal(state.jobs[0].id, 'j-snap');
  assert.equal(state.reconciledOnBoot, 3);

  delayedHttp.resolve({
    ok: true,
    status: 200,
    data: {
      jobs: [{ id: 'j-old', kind: 'pet.studio', status: 'running', title: 'Stale HTTP' }],
      reconciled_on_boot: 9,
    },
  });
  assert.equal(await refreshPromise, 'stale');
  assert.equal(state.jobs[0].id, 'j-snap');
  assert.equal(state.reconciledOnBoot, 3);
}

// 4) Post-login onAuthenticated advances authGen so a late pre-login 401 cannot kick user out
{
  const preLoginJobs = deferred();
  const postLoginJobs = deferred();
  let calls = 0;
  const { state, coord } = makeHarness({
    fetchAuthSession: async () => ({
      ok: true,
      status: 200,
      data: { authenticated: true, csrf_token: 'fresh-csrf' },
    }),
    fetchJobsList: () => {
      calls += 1;
      return calls === 1 ? preLoginJobs.promise : postLoginJobs.promise;
    },
  });

  const prePromise = coord.refreshJobs();
  coord.onAuthenticated('fresh-csrf');
  await new Promise((r) => setTimeout(r, 0));
  assert.equal(calls, 2);

  // Late pre-login 401 resolves after user has already started fresh authenticated boot
  preLoginJobs.resolve({ ok: false, status: 401, error: 'Old session' });
  await prePromise;
  assert.equal(state.authState, 'checking');

  postLoginJobs.resolve({ ok: true, status: 200, data: { jobs: [], reconciled_on_boot: 0 } });
  await new Promise((r) => setTimeout(r, 0));
  assert.equal(state.authState, 'ready');
  assert.equal(state.csrfToken, 'fresh-csrf');
}

// 5) Transient 503 schedules a retry that is cancelled on dispose()
{
  const { state, coord } = makeHarness({
    fetchIdentitySnapshot: async () => ({ ok: false, status: 503, error: 'Booting' }),
  });
  await coord.loadPersonalState();
  assert.equal(state.authState, 'checking');
  assert.equal(state.scheduledRetries.length, 1);
  assert.equal(state.scheduledRetries[0].cleared, false);
  coord.dispose();
  assert.equal(state.scheduledRetries[0].cleared, true);
}

// 5b) StrictMode-style dispose() + restart invalidates in-flight load & refresh (late 401/200 no-op)
{
  const oldId = deferred();
  const oldJobs = deferred();
  const freshJobs = deferred();
  let idCalls = 0;
  let jobsCalls = 0;
  const freshIdentity = { ...SAMPLE_IDENTITY, head_sha: 'fresh-head' };
  const { state, coord } = makeHarness({
    fetchIdentitySnapshot: () => {
      idCalls += 1;
      return idCalls === 1
        ? oldId.promise
        : Promise.resolve({ ok: true, status: 200, data: freshIdentity });
    },
    fetchJobsList: () => {
      jobsCalls += 1;
      return jobsCalls === 1 ? oldJobs.promise : freshJobs.promise;
    },
  });

  const staleLoad = coord.loadPersonalState();
  const staleRefresh = coord.refreshJobs();
  await new Promise((r) => setTimeout(r, 0));
  assert.equal(idCalls, 1);
  assert.equal(jobsCalls, 1);

  // StrictMode cleanup -> dispose() invalidates both in-flight requests, then remount starts fresh
  coord.dispose();
  const freshLoad = coord.loadPersonalState();
  await new Promise((r) => setTimeout(r, 0));
  assert.equal(idCalls, 2);
  assert.equal(jobsCalls, 2);

  freshJobs.resolve({
    ok: true,
    status: 200,
    data: {
      jobs: [{ id: 'j-fresh', kind: 'code.delegate', status: 'running', title: 'Fresh' }],
      reconciled_on_boot: 2,
    },
  });
  await freshLoad;
  assert.equal(state.authState, 'ready');
  assert.equal(state.identitySnap.head_sha, 'fresh-head');
  assert.equal(state.jobs[0].id, 'j-fresh');
  assert.equal(state.reconciledOnBoot, 2);

  // Now settle the pre-dispose requests: a late 401 and a late 200 must NOT clobber fresh state
  oldJobs.resolve({ ok: false, status: 401, error: 'Stale pre-dispose 401' });
  oldId.resolve({ ok: true, status: 200, data: SAMPLE_IDENTITY });
  await Promise.all([staleLoad, staleRefresh]);
  assert.equal(state.authState, 'ready');
  assert.equal(state.identitySnap.head_sha, 'fresh-head');
  assert.equal(state.jobs[0].id, 'j-fresh');
  assert.equal(state.reconciledOnBoot, 2);
}

// 5c) Standalone dispose() with in-flight jobs 200 (no restart) must not write stale jobs
{
  const pendingJobs = deferred();
  const { state, coord } = makeHarness({
    fetchJobsList: () => pendingJobs.promise,
  });
  const staleRefresh = coord.refreshJobs();
  coord.dispose();
  pendingJobs.resolve({
    ok: true,
    status: 200,
    data: {
      jobs: [{ id: 'j-after-unmount', kind: 'code.delegate', status: 'running', title: 'Ghost' }],
      reconciled_on_boot: 7,
    },
  });
  assert.equal(await staleRefresh, 'stale');
  assert.equal(state.jobs.length, 0);
  assert.equal(state.reconciledOnBoot, 0);
}

// 6) encodeMonoPcm16Wav validates raw sampleRate strictly before rounding
{
  for (const bad of [7999.75, 192000.25, 0, -48000, Number.NaN, Number.POSITIVE_INFINITY]) {
    assert.throws(() => encodeMonoPcm16Wav(new Float32Array(128), bad), RangeError);
  }
  for (const good of [8000, 44100, 48000, 192000]) {
    const blob = encodeMonoPcm16Wav(new Float32Array(2048), good);
    const view = new DataView(await blob.arrayBuffer());
    assert.equal(view.getUint32(24, true), good);
    assert.equal(view.getUint32(28, true), good * 2);
    assert.equal(view.getUint32(40, true) / view.getUint16(32, true) / view.getUint32(24, true), 2048 / good);
  }
}

console.log('test-rfc0007-guards: 9/9 PASS');
