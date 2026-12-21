/**
 * Cordis-inspired DisposableScope for deterministic plugin resource teardown.
 *
 * Every listener, timer, event subscription, or child scope registered on a
 * `DisposableScope` is cleaned up in reverse (LIFO) order when `dispose()` runs
 * — enabling leak-free `import -> commit -> THEN dispose` hot-remounts.
 */

export type Disposer = () => void;

export interface EventTargetLike {
  addEventListener: (
    type: string,
    listener: EventListenerOrEventListenerObject,
    options?: boolean | AddEventListenerOptions,
  ) => void;
  removeEventListener: (
    type: string,
    listener: EventListenerOrEventListenerObject,
    options?: boolean | EventListenerOptions,
  ) => void;
}

export class DisposableScope {
  private readonly disposers: Set<Disposer> = new Set();
  private _disposed = false;

  get disposed(): boolean {
    return this._disposed;
  }

  get size(): number {
    return this.disposers.size;
  }

  /** Register a cleanup callback. If already disposed, runs immediately. */
  register(disposer: Disposer): Disposer {
    if (this._disposed) {
      try {
        disposer();
      } catch {
        // Isolate teardown errors on already-disposed scopes.
      }
      return () => {};
    }
    let active = true;
    const wrapped: Disposer = () => {
      if (!active) return;
      active = false;
      this.disposers.delete(wrapped);
      disposer();
    };
    this.disposers.add(wrapped);
    return wrapped;
  }

  /** Attach an event listener and automatically remove it on dispose. */
  on(
    target: EventTargetLike,
    event: string,
    listener: EventListenerOrEventListenerObject,
    options?: boolean | AddEventListenerOptions,
  ): Disposer {
    if (this._disposed) return () => {};
    target.addEventListener(event, listener, options);
    return this.register(() => {
      target.removeEventListener(event, listener, options);
    });
  }

  /** Schedule a timeout or interval that automatically clears on dispose. */
  timer(fn: () => void, ms: number, kind: 'timeout' | 'interval' = 'timeout'): Disposer {
    if (this._disposed) return () => {};
    if (kind === 'interval') {
      const id = setInterval(() => {
        if (!this._disposed) fn();
      }, ms);
      return this.register(() => clearInterval(id));
    }
    let handle: Disposer = () => {};
    const id = setTimeout(() => {
      this.disposers.delete(handle);
      if (!this._disposed) fn();
    }, ms);
    handle = this.register(() => clearTimeout(id));
    return handle;
  }

  /** Create a nested child scope automatically disposed with this parent. */
  child(): DisposableScope {
    const sub = new DisposableScope();
    if (this._disposed) {
      sub.dispose();
      return sub;
    }
    this.register(() => sub.dispose());
    return sub;
  }

  /** Idempotent LIFO disposal; one throwing disposer never aborts siblings. */
  dispose(): void {
    if (this._disposed) return;
    this._disposed = true;
    const list = Array.from(this.disposers).reverse();
    this.disposers.clear();
    for (const fn of list) {
      try {
        fn();
      } catch {
        // Keep tearing down remaining resources.
      }
    }
  }
}
