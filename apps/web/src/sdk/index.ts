/**
 * `@alex/sdk` — Single-instance browser SDK for live `.tsx` plugins.
 *
 * Exports:
 * - `definePlugin({ mount(ctx) })` + `bootstrapSandboxPlugin`
 * - `DisposableScope` (Cordis-inspired deterministic cleanup)
 * - Capability-scoped `postMessage` broker hooks (`useAlexSdk`, `useCallTool`, `useSessionState`, `useEvent`, `useStyle`)
 * - Alexandria-tokenized primitives (`Card`, `Metric`, `DataTable`, `Badge`, `Button`, `Stack`, `SimpleChart`)
 */

import React from 'react';
import { createRoot } from 'react-dom/client';
import {
  AlexSdkProvider,
  createBrokerClient,
  type PluginBrokerClient,
} from './broker';
import { DisposableScope, type Disposer } from './scope';

export * from './scope';
export * from './broker';
export * from './components';

export interface PluginContext {
  readonly root: HTMLElement;
  readonly plugin: string;
  readonly graphRev: string;
  readonly scope: DisposableScope;
  readonly client: PluginBrokerClient;
  readonly services: {
    readonly tools: {
      call: PluginBrokerClient['callTool'];
    };
    readonly kv: {
      get: PluginBrokerClient['kvGet'];
      set: PluginBrokerClient['kvSet'];
      delete: PluginBrokerClient['kvDelete'];
    };
    readonly events: {
      subscribe: PluginBrokerClient['subscribeEvent'];
    };
  };
  callTool: PluginBrokerClient['callTool'];
  kvGet: PluginBrokerClient['kvGet'];
  kvSet: PluginBrokerClient['kvSet'];
  kvDelete: PluginBrokerClient['kvDelete'];
  subscribeEvent: PluginBrokerClient['subscribeEvent'];
}

export interface PluginDefinition {
  readonly __alexPlugin: true;
  readonly id?: string;
  mount: (ctx: PluginContext) => void | Disposer | Promise<void | Disposer>;
}

/**
 * Define a live Alex UI plugin with explicit lifecycle control (`mount(ctx)`).
 */
export function definePlugin(def: {
  id?: string;
  mount: PluginDefinition['mount'];
}): PluginDefinition {
  return {
    __alexPlugin: true,
    id: def.id,
    mount: def.mount,
  };
}

interface ErrorBoundaryState {
  error: Error | null;
}

export class PluginErrorBoundary extends React.Component<
  {
    plugin: string;
    onError?: (err: Error) => void;
    children: React.ReactNode;
  },
  ErrorBoundaryState
> {
  constructor(props: {
    plugin: string;
    onError?: (err: Error) => void;
    children: React.ReactNode;
  }) {
    super(props);
    this.state = { error: null };
  }

  static getDerivedStateFromError(error: Error): ErrorBoundaryState {
    return { error };
  }

  componentDidCatch(error: Error): void {
    this.props.onError?.(error);
  }

  render(): React.ReactNode {
    if (this.state.error) {
      return React.createElement(
        'div',
        {
          role: 'alert',
          style: {
            padding: '16px',
            margin: '12px',
            borderRadius: '12px',
            background: 'rgba(255, 62, 81, 0.12)',
            border: '1px solid var(--danger, #ff3e51)',
            color: 'var(--text, #ebe6da)',
            fontFamily: 'var(--mono, ui-monospace, monospace)',
            fontSize: '13px',
          },
        },
        React.createElement(
          'strong',
          null,
          `Plugin "${this.props.plugin}" crashed during render:`,
        ),
        React.createElement(
          'pre',
          { style: { marginTop: '8px', whiteSpace: 'pre-wrap' } },
          this.state.error.message,
        ),
      );
    }
    return this.props.children;
  }
}

function isPluginDefinition(value: unknown): value is PluginDefinition {
  return (
    Boolean(value) &&
    typeof value === 'object' &&
    '__alexPlugin' in (value as Record<string, unknown>) &&
    typeof (value as PluginDefinition).mount === 'function'
  );
}

/**
 * Bootstrap a compiled `.tsx` plugin inside `/_alex/sandbox/<graph_rev>/<plugin>/<entry>`.
 *
 * Supports both:
 * 1. `export default definePlugin({ mount(ctx) { ... } })`
 * 2. `export default function MyPluginPage() { return <Card>...</Card>; }`
 *
 * Signals `ready` to the host broker ONLY after React commits (or `mount()` resolves)
 * so the host can execute `import -> commit -> THEN dispose` safely.
 */
export async function bootstrapSandboxPlugin(opts: {
  root: HTMLElement;
  plugin: string;
  graphRev: string;
  moduleExports: Record<string, unknown>;
  client?: PluginBrokerClient;
}): Promise<DisposableScope> {
  const scope = new DisposableScope();
  const client =
    opts.client ??
    createBrokerClient({
      plugin: opts.plugin,
      graphRev: opts.graphRev,
      scope,
    });

  const ctx: PluginContext = {
    root: opts.root,
    plugin: opts.plugin,
    graphRev: opts.graphRev,
    scope,
    client,
    services: {
      tools: { call: client.callTool.bind(client) },
      kv: {
        get: client.kvGet.bind(client),
        set: client.kvSet.bind(client),
        delete: client.kvDelete.bind(client),
      },
      events: { subscribe: client.subscribeEvent.bind(client) },
    },
    callTool: client.callTool.bind(client),
    kvGet: client.kvGet.bind(client),
    kvSet: client.kvSet.bind(client),
    kvDelete: client.kvDelete.bind(client),
    subscribeEvent: client.subscribeEvent.bind(client),
  };

  const exported = opts.moduleExports.default ?? opts.moduleExports.plugin;

  if (isPluginDefinition(exported)) {
    const cleanup = await exported.mount(ctx);
    if (typeof cleanup === 'function') {
      scope.register(cleanup);
    }
    client.notifyReady();
    return scope;
  }

  if (typeof exported === 'function') {
    const Component = exported as React.ComponentType<{ ctx?: PluginContext }>;
    const reactRoot = createRoot(opts.root);
    scope.register(() => {
      reactRoot.unmount();
    });

    const CommitNotifier: React.FC<{ children: React.ReactNode }> = ({ children }) => {
      React.useEffect(() => {
        client.notifyReady();
      }, []);
      return React.createElement(React.Fragment, null, children);
    };

    reactRoot.render(
      React.createElement(
        PluginErrorBoundary,
        {
          plugin: opts.plugin,
          onError: (err: Error) => client.notifyError(err),
          children: React.createElement(
            AlexSdkProvider,
            { client },
            React.createElement(
              CommitNotifier,
              null,
              React.createElement(Component, { ctx }),
            ),
          ),
        },
      ),
    );
    return scope;
  }

  const err = new Error(
    `Plugin "${opts.plugin}" entry must export default definePlugin({ mount }) or a React component`,
  );
  client.notifyError(err);
  throw err;
}
