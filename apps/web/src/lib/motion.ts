import { reducedMotion } from './springs';

export const reduceMotion = reducedMotion;

/** Thrown through a scripted sequence when Start over (or a newer run) supersedes it. */
export const CANCELLED = Symbol('cancelled');

/**
 * A run token for scripted sequences. `sleep` rejects with CANCELLED once the
 * run has been superseded, so a stale sequence stops at its next pause instead
 * of writing into a conversation that has moved on.
 */
export interface Run {
  readonly alive: () => boolean;
  readonly sleep: (ms: number) => Promise<void>;
  readonly signal: AbortSignal;
}

export function createRunner() {
  let epoch = 0;
  let controller = new AbortController();
  return {
    /** Start a run tied to the current epoch. */
    run(): Run {
      const at = epoch;
      const alive = () => at === epoch;
      return {
        alive,
        signal: controller.signal,
        sleep: (ms) =>
          new Promise((resolve, reject) => {
            setTimeout(() => (alive() ? resolve() : reject(CANCELLED)), reduceMotion() ? ms * 0.3 : ms);
          }),
      };
    },
    /** Cancel every run in flight. */
    cancel() {
      epoch++;
      controller.abort();
      controller = new AbortController();
    },
  };
}
