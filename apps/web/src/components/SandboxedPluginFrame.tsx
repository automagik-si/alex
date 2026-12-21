/**
 * SandboxedPluginFrame — Hosts a live `.tsx` plugin inside a credential-free
 * `<iframe sandbox="allow-scripts">` pointing at `/_alex/sandbox/<graph_rev>/<plugin>/<entry>`.
 *
 * Key guarantees:
 * 1. **Zero credential exposure:** `sandbox="allow-scripts"` (NO `allow-same-origin`!)
 *    enforces opaque origin + CSP `connect-src 'none'`. All tool/KV/event requests pass
 *    through the host-side capability broker below, which validates allowlists before forwarding.
 * 2. **Import -> Commit -> THEN Dispose hot-remount:** When `repo.changed` announces a new
 *    `graphRev`, a hidden candidate iframe mounts alongside the active last-good iframe.
 *    Only after the candidate posts `ready` (commit) do we swap it in and dispose the old
 *    generation. If the candidate errors or times out, the last-good generation stays alive
 *    and a loud diagnostic banner surfaces the failure!
 * 3. **`?safe` Recovery Mode:** When `?safe` is present in the URL (or `safeMode={true}`),
 *    all editable plugins are bypassed completely and a baked-in safe recovery banner renders.
 */

import React, { useCallback, useEffect, useReducer, useRef } from 'react';
import {
  ALEX_BROKER_PROTOCOL,
  type HostToSandboxMessage,
  type SandboxToHostMessage,
} from '../sdk/broker';
import {
  getAlexEventStream,
  matchTopic,
  type AlexEventStream,
  type AlexStreamEvent,
} from '../lib/eventStream';

export interface PluginGeneration {
  graphRev: string;
  entry: string;
  key: string;
}

export interface PluginDiagnosticBanner {
  graphRev: string;
  message: string;
  stack?: string;
  ts: number;
}

export interface GenerationState {
  active: PluginGeneration | null;
  candidate: PluginGeneration | null;
  diagnostic: PluginDiagnosticBanner | null;
  swapCount: number;
}

export type GenerationAction =
  | { type: 'stage_candidate'; graphRev: string; entry: string }
  | { type: 'candidate_ready'; graphRev: string }
  | { type: 'candidate_error'; graphRev: string; message: string; stack?: string }
  | { type: 'active_error'; graphRev: string; message: string; stack?: string }
  | { type: 'dismiss_diagnostic' };

let generationSeq = 0;

function makeGen(graphRev: string, entry: string): PluginGeneration {
  return { graphRev, entry, key: `${graphRev}:${entry}:${++generationSeq}` };
}

/**
 * Pure state machine for `import -> commit -> THEN dispose` generation swapping.
 * Keeps `active` (last-good) intact whenever a candidate fails!
 */
export function generationReducer(
  state: GenerationState,
  action: GenerationAction,
): GenerationState {
  switch (action.type) {
    case 'stage_candidate': {
      if (
        state.active &&
        state.active.graphRev === action.graphRev &&
        state.active.entry === action.entry &&
        !state.candidate
      ) {
        return state;
      }
      if (
        state.candidate &&
        state.candidate.graphRev === action.graphRev &&
        state.candidate.entry === action.entry
      ) {
        return state;
      }
      return {
        ...state,
        candidate: makeGen(action.graphRev, action.entry),
      };
    }

    case 'candidate_ready': {
      if (!state.candidate || state.candidate.graphRev !== action.graphRev) {
        return state;
      }
      return {
        active: state.candidate,
        candidate: null,
        diagnostic: null,
        swapCount: state.swapCount + 1,
      };
    }

    case 'candidate_error': {
      if (!state.candidate || state.candidate.graphRev !== action.graphRev) {
        return state;
      }
      // Keep `state.active` (last-good generation) alive & visible!
      return {
        ...state,
        candidate: null,
        diagnostic: {
          graphRev: action.graphRev,
          message: action.message,
          stack: action.stack,
          ts: Date.now(),
        },
      };
    }

    case 'active_error': {
      return {
        ...state,
        diagnostic: {
          graphRev: action.graphRev,
          message: action.message,
          stack: action.stack,
          ts: Date.now(),
        },
      };
    }

    case 'dismiss_diagnostic': {
      return { ...state, diagnostic: null };
    }
  }
}

export function createInitialGenerationState(graphRev: string, entry: string): GenerationState {
  return {
    active: null,
    candidate: makeGen(graphRev, entry),
    diagnostic: null,
    swapCount: 0,
  };
}

/**
 * Detect `?safe` recovery mode from a query string (defaults to `window.location.search`).
 * Treats `?safe`, `?safe=1`, `?safe=true` as active; `?safe=0` and `?safe=false` as inactive.
 */
export function isSafeMode(search?: string): boolean {
  const raw =
    search !== undefined
      ? search
      : typeof window !== 'undefined'
        ? window.location.search
        : '';
  if (!raw) return false;
  const params = new URLSearchParams(raw.startsWith('?') ? raw.slice(1) : raw);
  if (!params.has('safe')) return false;
  const val = (params.get('safe') ?? '').trim().toLowerCase();
  return val !== '0' && val !== 'false' && val !== 'off';
}

export interface PluginCapabilities {
  /** Allowed tool names (`'*'` allows all host-exposed tools; empty/undefined denies all). */
  allowedTools?: string[] | '*';
  /** Allowed SSE event topic patterns (`['task.*', 'repo.changed']`, etc.). */
  allowedEvents?: string[];
  /** Allow scoped plugin KV reads/writes (default `true`). */
  allowKv?: boolean;
}

export function isToolAuthorized(
  toolName: string,
  capabilities?: PluginCapabilities,
): boolean {
  const allowed = capabilities?.allowedTools;
  if (!allowed) return false;
  if (allowed === '*') return true;
  return allowed.includes(toolName);
}

export function isEventTopicAuthorized(
  topic: string,
  capabilities?: PluginCapabilities,
): boolean {
  const allowed = capabilities?.allowedEvents;
  if (!allowed || allowed.length === 0) return false;
  return allowed.some((pattern) => matchTopic(pattern, topic));
}

export interface SandboxedPluginFrameProps {
  plugin: string;
  graphRev: string;
  entry?: string;
  sandboxBaseUrl?: string;
  title?: string;
  theme?: 'night' | 'day';
  safeMode?: boolean;
  candidateTimeoutMs?: number;
  capabilities?: PluginCapabilities;
  eventStream?: AlexEventStream;
  onCallTool?: (
    toolName: string,
    args: Record<string, unknown>,
    ctx: { plugin: string; graphRev: string },
  ) => Promise<unknown>;
  onKvGet?: (plugin: string, key: string) => Promise<unknown>;
  onKvSet?: (plugin: string, key: string, value: unknown) => Promise<void>;
  onKvDelete?: (plugin: string, key: string) => Promise<void>;
  onExitSafeMode?: () => void;
  onGenerationCommitted?: (graphRev: string) => void;
  onCandidateError?: (diag: PluginDiagnosticBanner) => void;
  className?: string;
  style?: React.CSSProperties;
}

export function buildSandboxUrl(
  baseUrl: string,
  graphRev: string,
  plugin: string,
  entry: string,
): string {
  const cleanBase = baseUrl.replace(/\/+$/, '');
  const cleanEntry = entry.replace(/^\/+/, '');
  return `${cleanBase}/${encodeURIComponent(graphRev)}/${encodeURIComponent(plugin)}/${cleanEntry}`;
}

export const SandboxedPluginFrame: React.FC<SandboxedPluginFrameProps> = ({
  plugin,
  graphRev,
  entry = 'App.tsx',
  sandboxBaseUrl = '/_alex/sandbox',
  title,
  theme = 'night',
  safeMode: safeModeProp,
  candidateTimeoutMs = 12_000,
  capabilities,
  eventStream,
  onCallTool,
  onKvGet,
  onKvSet,
  onKvDelete,
  onExitSafeMode,
  onGenerationCommitted,
  onCandidateError,
  className,
  style,
}) => {
  const safe = safeModeProp ?? isSafeMode();
  const [genState, dispatch] = useReducer(
    generationReducer,
    undefined,
    () => createInitialGenerationState(graphRev, entry),
  );

  const activeIframeRef = useRef<HTMLIFrameElement | null>(null);
  const candidateIframeRef = useRef<HTMLIFrameElement | null>(null);
  const activeEventUnsubsRef = useRef<Map<string, () => void>>(new Map());
  const candidateEventUnsubsRef = useRef<Map<string, () => void>>(new Map());
  const prevActiveIframeRef = useRef<HTMLIFrameElement | null>(null);

  const stream = eventStream ?? (typeof window !== 'undefined' ? getAlexEventStream() : undefined);

  // Stage candidate whenever caller passes a newer graphRev or entry prop.
  useEffect(() => {
    if (safe) return;
    dispatch({ type: 'stage_candidate', graphRev, entry });
  }, [safe, graphRev, entry]);

  // Subscribe to multiplexed `repo.changed` events for zero-reload hot-remount!
  useEffect(() => {
    if (safe || !stream) return;
    return stream.subscribe<{
      plugin?: string;
      graph_rev?: string;
      graphRev?: string;
      plugins?: Record<string, { graph_rev?: string; graphRev?: string }>;
    }>('repo.changed', (ev: AlexStreamEvent) => {
      const payload = ev.payload as
        | {
            plugin?: string;
            graph_rev?: string;
            graphRev?: string;
            plugins?: Record<string, { graph_rev?: string; graphRev?: string }>;
          }
        | undefined;
      if (!payload || typeof payload !== 'object') return;
      let nextRev: string | undefined;
      if (payload.plugin === plugin) {
        nextRev = payload.graph_rev ?? payload.graphRev;
      } else if (payload.plugins && payload.plugins[plugin]) {
        nextRev = payload.plugins[plugin].graph_rev ?? payload.plugins[plugin].graphRev;
      }
      if (nextRev && typeof nextRev === 'string') {
        dispatch({ type: 'stage_candidate', graphRev: nextRev, entry });
      }
    });
  }, [safe, stream, plugin, entry]);

  // Guard against hung candidate iframe loads so last-good stays alive with a loud error.
  useEffect(() => {
    if (safe || !genState.candidate) return;
    const rev = genState.candidate.graphRev;
    const id = setTimeout(() => {
      const diag: PluginDiagnosticBanner = {
        graphRev: rev,
        message: `Candidate generation ${rev.slice(0, 10)} timed out after ${candidateTimeoutMs}ms before signalling ready`,
        ts: Date.now(),
      };
      dispatch({ type: 'candidate_error', graphRev: rev, message: diag.message });
      onCandidateError?.(diag);
    }, candidateTimeoutMs);
    return () => clearTimeout(id);
  }, [safe, genState.candidate, candidateTimeoutMs, onCandidateError]);

  // Propagate night/day theme changes to active sandboxed iframe.
  useEffect(() => {
    if (safe) return;
    const win = activeIframeRef.current?.contentWindow;
    if (win) {
      win.postMessage(
        { protocol: ALEX_BROKER_PROTOCOL, kind: 'theme', theme } satisfies HostToSandboxMessage,
        '*',
      );
    }
  }, [safe, theme, genState.active?.key]);

  // Dispose old active subscriptions when active generation swaps or unmounts.
  const clearSubs = useCallback((map: Map<string, () => void>) => {
    for (const unsub of map.values()) {
      try {
        unsub();
      } catch {
        // Ignore cleanup errors.
      }
    }
    map.clear();
  }, []);

  useEffect(() => {
    return () => {
      clearSubs(activeEventUnsubsRef.current);
      clearSubs(candidateEventUnsubsRef.current);
    };
  }, [clearSubs]);

  // Host-side capability broker listening to postMessage from active & candidate iframes.
  useEffect(() => {
    if (safe || typeof window === 'undefined') return;

    const reply = (
      target: MessageEventSource | null,
      id: string,
      ok: boolean,
      result?: unknown,
      error?: string,
    ) => {
      if (!target || typeof (target as Window).postMessage !== 'function') return;
      (target as Window).postMessage(
        {
          protocol: ALEX_BROKER_PROTOCOL,
          kind: 'rpc.response',
          id,
          ok,
          result,
          error,
        } satisfies HostToSandboxMessage,
        '*',
      );
    };

    const handleMessage = (event: MessageEvent) => {
      const data = event.data as SandboxToHostMessage | null | undefined;
      if (!data || typeof data !== 'object' || data.protocol !== ALEX_BROKER_PROTOCOL) {
        return;
      }

      const isActive =
        activeIframeRef.current !== null &&
        event.source === activeIframeRef.current.contentWindow;
      const isCandidate =
        candidateIframeRef.current !== null &&
        event.source === candidateIframeRef.current.contentWindow;
      if (!isActive && !isCandidate) {
        return;
      }
      if (data.plugin !== plugin) {
        return;
      }

      if (data.kind === 'hello') {
        (event.source as Window)?.postMessage(
          { protocol: ALEX_BROKER_PROTOCOL, kind: 'theme', theme } satisfies HostToSandboxMessage,
          '*',
        );
        return;
      }

      if (data.kind === 'ready') {
        if (isCandidate && genState.candidate && data.graphRev === genState.candidate.graphRev) {
          // Import -> Commit -> THEN Dispose:
          // Tell the previous active iframe to dispose its DisposableScope before unmounting it.
          const oldWin = prevActiveIframeRef.current?.contentWindow ?? activeIframeRef.current?.contentWindow;
          if (oldWin && oldWin !== event.source) {
            oldWin.postMessage(
              { protocol: ALEX_BROKER_PROTOCOL, kind: 'dispose' } satisfies HostToSandboxMessage,
              '*',
            );
          }
          clearSubs(activeEventUnsubsRef.current);
          // Promote candidate subscriptions to active.
          activeEventUnsubsRef.current = new Map(candidateEventUnsubsRef.current);
          candidateEventUnsubsRef.current.clear();

          dispatch({ type: 'candidate_ready', graphRev: data.graphRev });
          onGenerationCommitted?.(data.graphRev);
        }
        return;
      }

      if (data.kind === 'error') {
        const diag: PluginDiagnosticBanner = {
          graphRev: data.graphRev,
          message: data.message,
          stack: data.stack,
          ts: Date.now(),
        };
        if (isCandidate) {
          clearSubs(candidateEventUnsubsRef.current);
          dispatch({
            type: 'candidate_error',
            graphRev: data.graphRev,
            message: data.message,
            stack: data.stack,
          });
          onCandidateError?.(diag);
        } else {
          dispatch({
            type: 'active_error',
            graphRev: data.graphRev,
            message: data.message,
            stack: data.stack,
          });
        }
        return;
      }

      if (data.kind === 'rpc.request') {
        const subsMap = isCandidate ? candidateEventUnsubsRef.current : activeEventUnsubsRef.current;
        const { id, method, params } = data;

        if (method === 'tool.call') {
          const toolName = typeof params.name === 'string' ? params.name : '';
          const args =
            params.args && typeof params.args === 'object'
              ? (params.args as Record<string, unknown>)
              : {};
          if (!toolName || !isToolAuthorized(toolName, capabilities)) {
            reply(
              event.source,
              id,
              false,
              undefined,
              `capability_denied: plugin "${plugin}" is not authorized to call tool "${toolName}"`,
            );
            return;
          }
          if (!onCallTool) {
            reply(event.source, id, false, undefined, 'host tool broker not configured');
            return;
          }
          onCallTool(toolName, args, { plugin, graphRev: data.graphRev })
            .then((res) => reply(event.source, id, true, res))
            .catch((err: unknown) =>
              reply(
                event.source,
                id,
                false,
                undefined,
                err instanceof Error ? err.message : String(err),
              ),
            );
          return;
        }

        if (method === 'kv.get' || method === 'kv.set' || method === 'kv.delete') {
          if (capabilities?.allowKv === false) {
            reply(
              event.source,
              id,
              false,
              undefined,
              `capability_denied: plugin "${plugin}" does not have kv access`,
            );
            return;
          }
          const key = typeof params.key === 'string' ? params.key : '';
          if (!key) {
            reply(event.source, id, false, undefined, 'invalid kv key');
            return;
          }
          if (method === 'kv.get') {
            if (!onKvGet) {
              reply(event.source, id, true, { value: null });
              return;
            }
            onKvGet(plugin, key)
              .then((value) => reply(event.source, id, true, { value: value ?? null }))
              .catch((err: unknown) =>
                reply(
                  event.source,
                  id,
                  false,
                  undefined,
                  err instanceof Error ? err.message : String(err),
                ),
              );
            return;
          }
          if (method === 'kv.set') {
            if (!onKvSet) {
              reply(event.source, id, true, null);
              return;
            }
            onKvSet(plugin, key, params.value)
              .then(() => reply(event.source, id, true, null))
              .catch((err: unknown) =>
                reply(
                  event.source,
                  id,
                  false,
                  undefined,
                  err instanceof Error ? err.message : String(err),
                ),
              );
            return;
          }
          if (!onKvDelete) {
            reply(event.source, id, true, null);
            return;
          }
          onKvDelete(plugin, key)
            .then(() => reply(event.source, id, true, null))
            .catch((err: unknown) =>
              reply(
                event.source,
                id,
                false,
                undefined,
                err instanceof Error ? err.message : String(err),
              ),
            );
          return;
        }

        if (method === 'event.subscribe') {
          const topic = typeof params.topic === 'string' ? params.topic : '';
          if (!topic || !isEventTopicAuthorized(topic, capabilities)) {
            reply(
              event.source,
              id,
              false,
              undefined,
              `capability_denied: plugin "${plugin}" cannot subscribe to topic "${topic}"`,
            );
            return;
          }
          if (stream && !subsMap.has(topic)) {
            const targetWin = event.source as Window;
            const unsub = stream.subscribe(topic, (ev) => {
              targetWin.postMessage(
                {
                  protocol: ALEX_BROKER_PROTOCOL,
                  kind: 'event.push',
                  topic: ev.topic,
                  payload: ev.payload,
                  seq: ev.seq,
                } satisfies HostToSandboxMessage,
                '*',
              );
            });
            subsMap.set(topic, unsub);
          }
          reply(event.source, id, true, { subscribed: topic });
          return;
        }

        if (method === 'event.unsubscribe') {
          const topic = typeof params.topic === 'string' ? params.topic : '';
          const unsub = subsMap.get(topic);
          if (unsub) {
            unsub();
            subsMap.delete(topic);
          }
          reply(event.source, id, true, null);
        }
      }
    };

    window.addEventListener('message', handleMessage);
    return () => window.removeEventListener('message', handleMessage);
  }, [
    safe,
    plugin,
    theme,
    capabilities,
    stream,
    genState.candidate,
    onCallTool,
    onKvGet,
    onKvSet,
    onKvDelete,
    onGenerationCommitted,
    onCandidateError,
    clearSubs,
  ]);

  if (safe) {
    return (
      <section
        data-alex-safe-mode="true"
        role="status"
        className={className}
        style={{
          padding: '20px',
          borderRadius: 'var(--radius-card, 16px)',
          background: 'var(--surface, #181614)',
          border: '1px solid var(--gold-line, rgba(217, 180, 90, 0.42))',
          color: 'var(--text, #ebe6da)',
          fontFamily: 'var(--interface, system-ui, sans-serif)',
          ...style,
        }}
      >
        <div style={{ display: 'flex', alignItems: 'center', justifyContent: 'space-between', gap: '12px' }}>
          <div>
            <strong style={{ color: 'var(--gold, #d9b45a)' }}>Safe Recovery Mode (?safe)</strong>
            <p style={{ margin: '6px 0 0', fontSize: '13px', color: 'var(--text-muted, #b1a899)' }}>
              Editable live plugin <code>{plugin}</code> is bypassed so you can inspect diagnostics,
              chat with Alex, or roll back to <code>refs/alex/good</code> in the baked host shell.
            </p>
          </div>
          {onExitSafeMode && (
            <button
              type="button"
              onClick={onExitSafeMode}
              style={{
                padding: '7px 12px',
                borderRadius: 'var(--radius-ctl, 10px)',
                border: '1px solid var(--gold-line, rgba(217, 180, 90, 0.42))',
                background: 'var(--surface-2, #1f1c19)',
                color: 'var(--text, #ebe6da)',
                cursor: 'pointer',
              }}
            >
              Exit Safe Mode
            </button>
          )}
        </div>
      </section>
    );
  }

  return (
    <div
      data-alex-plugin-host={plugin}
      data-active-rev={genState.active?.graphRev ?? ''}
      data-candidate-rev={genState.candidate?.graphRev ?? ''}
      className={className}
      style={{
        position: 'relative',
        width: '100%',
        height: '100%',
        display: 'flex',
        flexDirection: 'column',
        ...style,
      }}
    >
      {genState.diagnostic && (
        <div
          role="alert"
          data-alex-plugin-diagnostic="true"
          style={{
            padding: '10px 14px',
            background: 'rgba(255, 62, 81, 0.14)',
            borderBottom: '1px solid var(--danger, #ff3e51)',
            color: 'var(--text, #ebe6da)',
            fontSize: '12px',
            fontFamily: 'var(--mono, ui-monospace, monospace)',
            display: 'flex',
            alignItems: 'center',
            justifyContent: 'space-between',
            gap: '12px',
          }}
        >
          <span>
            <strong>Plugin "{plugin}" reload failed</strong> (rev{' '}
            {genState.diagnostic.graphRev.slice(0, 10)}): {genState.diagnostic.message}
            {genState.active
              ? ` — keeping last-good rev ${genState.active.graphRev.slice(0, 10)} active.`
              : ''}
          </span>
          <span style={{ display: 'inline-flex', gap: '8px', flexShrink: 0 }}>
            <a
              href="?safe=1"
              style={{ color: 'var(--gold, #d9b45a)', textDecoration: 'underline' }}
            >
              Open ?safe
            </a>
            <button
              type="button"
              onClick={() => dispatch({ type: 'dismiss_diagnostic' })}
              style={{
                background: 'transparent',
                border: '1px solid var(--line-strong, #3b352f)',
                borderRadius: '6px',
                color: 'var(--text, #ebe6da)',
                padding: '2px 8px',
                cursor: 'pointer',
              }}
            >
              Dismiss
            </button>
          </span>
        </div>
      )}

      {genState.active && (
        <iframe
          key={genState.active.key}
          ref={(el) => {
            prevActiveIframeRef.current = activeIframeRef.current;
            activeIframeRef.current = el;
          }}
          title={title ?? `Alex plugin: ${plugin}`}
          sandbox="allow-scripts"
          referrerPolicy="no-referrer"
          src={buildSandboxUrl(
            sandboxBaseUrl,
            genState.active.graphRev,
            plugin,
            genState.active.entry,
          )}
          style={{
            border: 0,
            width: '100%',
            flex: '1 1 auto',
            minHeight: '240px',
            background: 'transparent',
          }}
        />
      )}

      {genState.candidate && (
        <iframe
          key={genState.candidate.key}
          ref={candidateIframeRef}
          title={`${title ?? plugin} (staging ${genState.candidate.graphRev.slice(0, 8)})`}
          sandbox="allow-scripts"
          referrerPolicy="no-referrer"
          aria-hidden="true"
          src={buildSandboxUrl(
            sandboxBaseUrl,
            genState.candidate.graphRev,
            plugin,
            genState.candidate.entry,
          )}
          style={{
            position: 'absolute',
            width: '1px',
            height: '1px',
            opacity: 0,
            pointerEvents: 'none',
            border: 0,
          }}
        />
      )}
    </div>
  );
};
