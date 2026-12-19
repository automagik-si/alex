/**
 * Capability-scoped `postMessage` broker client for sandboxed `.tsx` plugins.
 *
 * Inside `<iframe sandbox="allow-scripts">` (opaque origin, `connect-src 'none'`),
 * plugins NEVER touch cookies, CSRF tokens, or raw `/v1/*` endpoints. All tools,
 * KV persistence, and live event subscriptions flow strictly through this RPC
 * bridge to the host-side capability broker in `SandboxedPluginFrame.tsx`.
 */

import React, { createContext, useCallback, useContext, useEffect, useRef, useState } from 'react';
import { DisposableScope, type Disposer } from './scope';

export const ALEX_BROKER_PROTOCOL = 'alex.plugin.broker.v1' as const;

export type BrokerRpcMethod =
  | 'tool.call'
  | 'kv.get'
  | 'kv.set'
  | 'kv.delete'
  | 'event.subscribe'
  | 'event.unsubscribe';

export type SandboxToHostMessage =
  | {
      protocol: typeof ALEX_BROKER_PROTOCOL;
      kind: 'hello' | 'ready';
      plugin: string;
      graphRev: string;
    }
  | {
      protocol: typeof ALEX_BROKER_PROTOCOL;
      kind: 'error';
      plugin: string;
      graphRev: string;
      message: string;
      stack?: string;
    }
  | {
      protocol: typeof ALEX_BROKER_PROTOCOL;
      kind: 'resize';
      plugin: string;
      graphRev: string;
      height: number;
    }
  | {
      protocol: typeof ALEX_BROKER_PROTOCOL;
      kind: 'rpc.request';
      id: string;
      plugin: string;
      graphRev: string;
      method: BrokerRpcMethod;
      params: Record<string, unknown>;
    };

export type HostToSandboxMessage =
  | {
      protocol: typeof ALEX_BROKER_PROTOCOL;
      kind: 'rpc.response';
      id: string;
      ok: boolean;
      result?: unknown;
      error?: string;
    }
  | {
      protocol: typeof ALEX_BROKER_PROTOCOL;
      kind: 'event.push';
      topic: string;
      payload: unknown;
      seq?: number;
    }
  | {
      protocol: typeof ALEX_BROKER_PROTOCOL;
      kind: 'theme';
      theme: 'night' | 'day';
    }
  | {
      protocol: typeof ALEX_BROKER_PROTOCOL;
      kind: 'dispose';
    };

export interface PluginBrokerClient {
  readonly plugin: string;
  readonly graphRev: string;
  readonly scope: DisposableScope;
  callTool<T = unknown>(
    name: string,
    args?: Record<string, unknown>,
    options?: { timeoutMs?: number },
  ): Promise<T>;
  kvGet<T = unknown>(key: string): Promise<T | null>;
  kvSet<T = unknown>(key: string, value: T): Promise<void>;
  kvDelete(key: string): Promise<void>;
  subscribeEvent<T = unknown>(
    topic: string,
    fn: (payload: T, meta?: { topic: string; seq?: number }) => void,
  ): Disposer;
  notifyReady(): void;
  notifyError(err: unknown): void;
  notifyResize(height: number): void;
  dispose(): void;
}

export interface CreateBrokerClientOptions {
  plugin: string;
  graphRev: string;
  scope?: DisposableScope;
  defaultTimeoutMs?: number;
  postToHost?: (message: SandboxToHostMessage) => void;
  listenWindow?: Pick<Window, 'addEventListener' | 'removeEventListener'>;
}

function nextReqId(seq: number): string {
  return `req_${seq}_${Math.random().toString(36).slice(2, 8)}`;
}

/** Validate stylesheet hrefs so `useStyle` can only load local plugin/vendor CSS. */
export function isAllowedStyleHref(href: string): boolean {
  const trimmed = href.trim();
  if (!trimmed || trimmed.includes('\0')) return false;
  if (trimmed.startsWith('/_alex/mod/') || trimmed.startsWith('/_alex/vendor/')) {
    return !trimmed.includes('..');
  }
  if (trimmed.startsWith('./') && !trimmed.includes('..') && trimmed.endsWith('.css')) {
    return true;
  }
  return false;
}

export function createBrokerClient(options: CreateBrokerClientOptions): PluginBrokerClient {
  const scope = options.scope ?? new DisposableScope();
  const defaultTimeoutMs = options.defaultTimeoutMs ?? 30_000;
  const plugin = options.plugin;
  const graphRev = options.graphRev;

  const postToHost =
    options.postToHost ??
    ((msg: SandboxToHostMessage) => {
      if (typeof window !== 'undefined' && window.parent && window.parent !== window) {
        // Sandboxed iframes have opaque origin ("null"), so targetOrigin must be "*".
        // The host strictly validates `event.source === iframe.contentWindow`.
        window.parent.postMessage(msg, '*');
      }
    });

  let seq = 0;
  const pending = new Map<
    string,
    {
      resolve: (value: unknown) => void;
      reject: (err: Error) => void;
      cancelTimer: Disposer;
    }
  >();
  const topicListeners = new Map<
    string,
    Set<(payload: unknown, meta?: { topic: string; seq?: number }) => void>
  >();

  const request = <T>(
    method: BrokerRpcMethod,
    params: Record<string, unknown>,
    timeoutMs = defaultTimeoutMs,
  ): Promise<T> => {
    if (scope.disposed) {
      return Promise.reject(new Error(`broker client for plugin "${plugin}" is disposed`));
    }
    const id = nextReqId(++seq);
    return new Promise<T>((resolve, reject) => {
      const cancelTimer = scope.timer(() => {
        const entry = pending.get(id);
        if (!entry) return;
        pending.delete(id);
        reject(new Error(`broker RPC "${method}" timed out after ${timeoutMs}ms`));
      }, timeoutMs);

      pending.set(id, {
        resolve: (v) => resolve(v as T),
        reject,
        cancelTimer,
      });

      postToHost({
        protocol: ALEX_BROKER_PROTOCOL,
        kind: 'rpc.request',
        id,
        plugin,
        graphRev,
        method,
        params,
      });
    });
  };

  const handleHostMessage = (event: MessageEvent) => {
    const data = event.data as HostToSandboxMessage | null | undefined;
    if (!data || typeof data !== 'object' || data.protocol !== ALEX_BROKER_PROTOCOL) return;

    if (data.kind === 'rpc.response') {
      const entry = pending.get(data.id);
      if (!entry) return;
      pending.delete(data.id);
      entry.cancelTimer();
      if (data.ok) {
        entry.resolve(data.result);
      } else {
        entry.reject(new Error(data.error || 'broker RPC failed'));
      }
      return;
    }

    if (data.kind === 'event.push') {
      for (const [pattern, listeners] of topicListeners.entries()) {
        if (matchBrokerTopic(pattern, data.topic)) {
          for (const fn of Array.from(listeners)) {
            try {
              fn(data.payload, { topic: data.topic, seq: data.seq });
            } catch {
              // Keep delivering to remaining listeners.
            }
          }
        }
      }
      return;
    }

    if (data.kind === 'theme' && typeof document !== 'undefined') {
      if (data.theme === 'day') {
        document.documentElement.setAttribute('data-theme', 'day');
      } else {
        document.documentElement.removeAttribute('data-theme');
      }
      return;
    }

    if (data.kind === 'dispose') {
      scope.dispose();
    }
  };

  const win = options.listenWindow ?? (typeof window !== 'undefined' ? window : undefined);
  if (win) {
    scope.on(win, 'message', handleHostMessage as EventListener);
  }

  scope.register(() => {
    for (const [id, entry] of pending.entries()) {
      pending.delete(id);
      entry.cancelTimer();
      entry.reject(new Error('plugin scope disposed'));
    }
    topicListeners.clear();
  });

  postToHost({
    protocol: ALEX_BROKER_PROTOCOL,
    kind: 'hello',
    plugin,
    graphRev,
  });

  return {
    plugin,
    graphRev,
    scope,
    callTool<T = unknown>(
      name: string,
      args: Record<string, unknown> = {},
      callOpts?: { timeoutMs?: number },
    ): Promise<T> {
      return request<T>('tool.call', { name, args }, callOpts?.timeoutMs ?? defaultTimeoutMs);
    },
    async kvGet<T = unknown>(key: string): Promise<T | null> {
      const res = await request<{ value: T | null } | T | null>('kv.get', { key });
      if (res && typeof res === 'object' && 'value' in (res as Record<string, unknown>)) {
        return ((res as { value: T | null }).value ?? null) as T | null;
      }
      return (res ?? null) as T | null;
    },
    async kvSet<T = unknown>(key: string, value: T): Promise<void> {
      await request<void>('kv.set', { key, value });
    },
    async kvDelete(key: string): Promise<void> {
      await request<void>('kv.delete', { key });
    },
    subscribeEvent<T = unknown>(
      topic: string,
      fn: (payload: T, meta?: { topic: string; seq?: number }) => void,
    ): Disposer {
      if (scope.disposed) return () => {};
      let set = topicListeners.get(topic);
      const isFirst = !set || set.size === 0;
      if (!set) {
        set = new Set();
        topicListeners.set(topic, set);
      }
      const wrapped = fn as (payload: unknown, meta?: { topic: string; seq?: number }) => void;
      set.add(wrapped);
      if (isFirst) {
        void request<void>('event.subscribe', { topic }).catch(() => {
          // Subscription rejections surface if caller awaits explicit RPC; ignore detached teardown races.
        });
      }
      return scope.register(() => {
        const current = topicListeners.get(topic);
        if (!current) return;
        current.delete(wrapped);
        if (current.size === 0) {
          topicListeners.delete(topic);
          if (!scope.disposed) {
            void request<void>('event.unsubscribe', { topic }).catch(() => {});
          }
        }
      });
    },
    notifyReady(): void {
      postToHost({
        protocol: ALEX_BROKER_PROTOCOL,
        kind: 'ready',
        plugin,
        graphRev,
      });
    },
    notifyError(err: unknown): void {
      const message = err instanceof Error ? err.message : String(err);
      const stack = err instanceof Error ? err.stack : undefined;
      postToHost({
        protocol: ALEX_BROKER_PROTOCOL,
        kind: 'error',
        plugin,
        graphRev,
        message,
        stack,
      });
    },
    notifyResize(height: number): void {
      postToHost({
        protocol: ALEX_BROKER_PROTOCOL,
        kind: 'resize',
        plugin,
        graphRev,
        height,
      });
    },
    dispose(): void {
      scope.dispose();
    },
  };
}

export function matchBrokerTopic(pattern: string, topic: string): boolean {
  if (pattern === '*' || pattern === topic) return true;
  if (pattern.endsWith('.*')) {
    const prefix = pattern.slice(0, -1); // includes trailing '.'
    return topic.startsWith(prefix);
  }
  return false;
}

// ---------------------------------------------------------------------------
// React Context & Hooks for live `.tsx` plugins
// ---------------------------------------------------------------------------

export const AlexSdkContext = createContext<PluginBrokerClient | null>(null);

export const AlexSdkProvider: React.FC<{
  client: PluginBrokerClient;
  children?: React.ReactNode;
}> = ({ client, children }) =>
  React.createElement(AlexSdkContext.Provider, { value: client }, children);

export function useAlexSdk(): PluginBrokerClient {
  const ctx = useContext(AlexSdkContext);
  if (!ctx) {
    throw new Error('useAlexSdk() must be used inside a sandboxed @alex/sdk plugin');
  }
  return ctx;
}

export function useCallTool() {
  const sdk = useAlexSdk();
  return sdk.callTool;
}

/**
 * Persistable plugin session state backed by the host-scoped `kvGet` / `kvSet` broker.
 */
export function useSessionState<T>(
  key: string,
  initialValue: T,
): [T, (next: T | ((prev: T) => T)) => void, { loading: boolean; error: string | null }] {
  const sdk = useContext(AlexSdkContext);
  const [value, setValue] = useState<T>(initialValue);
  const [loading, setLoading] = useState<boolean>(Boolean(sdk));
  const [error, setError] = useState<string | null>(null);
  const latestRef = useRef<T>(value);
  latestRef.current = value;

  useEffect(() => {
    if (!sdk) {
      setLoading(false);
      return;
    }
    let cancelled = false;
    setLoading(true);
    sdk
      .kvGet<T>(key)
      .then((stored) => {
        if (cancelled) return;
        if (stored !== null && stored !== undefined) {
          setValue(stored);
        }
        setError(null);
      })
      .catch((err: unknown) => {
        if (cancelled) return;
        setError(err instanceof Error ? err.message : String(err));
      })
      .finally(() => {
        if (!cancelled) setLoading(false);
      });
    return () => {
      cancelled = true;
    };
  }, [sdk, key]);

  const setPersisted = useCallback(
    (next: T | ((prev: T) => T)) => {
      const resolved =
        typeof next === 'function' ? (next as (prev: T) => T)(latestRef.current) : next;
      latestRef.current = resolved;
      setValue(resolved);
      if (sdk) {
        sdk.kvSet(key, resolved).catch((err: unknown) => {
          setError(err instanceof Error ? err.message : String(err));
        });
      }
    },
    [sdk, key],
  );

  return [value, setPersisted, { loading, error }];
}

/**
 * Subscribe to a host-brokered SSE event topic with automatic teardown.
 */
export function useEvent<T = unknown>(
  topic: string,
  handler: (payload: T, meta?: { topic: string; seq?: number }) => void,
): void {
  const sdk = useContext(AlexSdkContext);
  const handlerRef = useRef(handler);
  handlerRef.current = handler;

  useEffect(() => {
    if (!sdk) return;
    return sdk.subscribeEvent<T>(topic, (payload, meta) => {
      handlerRef.current(payload, meta);
    });
  }, [sdk, topic]);
}

/**
 * Inject a plugin-scoped stylesheet (`@scope`-wrapped by `tsx_host`) and remove it on unmount.
 */
export function useStyle(href: string): void {
  const sdk = useContext(AlexSdkContext);

  useEffect(() => {
    if (typeof document === 'undefined' || !href) return;
    const resolvedHref =
      href.startsWith('./') && sdk
        ? `/_alex/mod/${sdk.graphRev}/${sdk.plugin}/${href.slice(2)}`
        : href;
    if (!isAllowedStyleHref(resolvedHref)) {
      return;
    }
    const link = document.createElement('link');
    link.rel = 'stylesheet';
    link.href = resolvedHref;
    link.dataset.alexPluginStyle = sdk?.plugin ?? 'plugin';
    document.head.appendChild(link);
    return () => {
      link.remove();
    };
  }, [sdk, href]);
}
