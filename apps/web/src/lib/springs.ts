import { useLayoutEffect, useRef, type RefObject } from 'react';

/**
 * Unfold's spring engine, ported from the desktop app's `src/client/motion.js`.
 * A damped spring is sampled into a 25-point CSS `linear()` curve, so CSS
 * transitions, CSS keyframes and WAAPI all move with the same physics.
 */
export interface SpringCurve {
  /** Settling time in ms (within 0.1% of rest). */
  duration: number;
  /** CSS `linear(...)` easing with 25 samples of the spring. */
  easing: string;
  stiffness: number;
  damping: number;
  /** The spring's position (0 → 1, may overshoot) `seconds` after release. */
  at: (seconds: number) => number;
}

export const reducedMotion = (): boolean =>
  typeof window !== 'undefined' && window.matchMedia?.('(prefers-reduced-motion: reduce)').matches === true;

export function springEasing(stiffness: number, damping: number): SpringCurve {
  const w0 = Math.sqrt(stiffness);
  const zeta = damping / (2 * w0);
  const at = (t: number): number => {
    if (zeta >= 1) return 1 - (1 + w0 * t) * Math.exp(-w0 * t);
    const wd = w0 * Math.sqrt(1 - zeta * zeta);
    return 1 - Math.exp(-zeta * w0 * t) * (Math.cos(wd * t) + ((zeta * w0) / wd) * Math.sin(wd * t));
  };
  let end = 0.05;
  while (end < 2 && Math.abs(1 - at(end)) > 1e-3) end += 0.01;
  const points = Array.from({ length: 25 }, (_, index) => (index === 24 ? 1 : at((end * index) / 24)).toFixed(4));
  return { duration: Math.round(end * 1e3), easing: `linear(${points.join(',')})`, stiffness, damping, at };
}

export const SPRING_SHAPE = springEasing(400, 31.2);
export const SPRING_TAP = springEasing(900, 48);
export const SPRING_LIST = springEasing(484, 35.2);
export const SPRING_STRETCH = springEasing(320, 20);
export const SPRING_POP = springEasing(500, 22);
export const SPRING_LEAD = springEasing(784, 48.2);
export const SPRING_TRAIL = springEasing(289, 29.2);

/** A CSS `transition` value: every property on the same spring. */
export const spring = (curve: SpringCurve, ...properties: string[]): string =>
  properties.map((property) => `${property} ${curve.duration}ms ${curve.easing}`).join(',');

const CSS_SPRINGS: Record<string, SpringCurve> = {
  shape: SPRING_SHAPE,
  tap: SPRING_TAP,
  list: SPRING_LIST,
  stretch: SPRING_STRETCH,
  pop: SPRING_POP,
  lead: SPRING_LEAD,
  trail: SPRING_TRAIL,
};

/**
 * Publish each spring as `--spring-<name>` (the easing) and `--spring-<name>-ms`
 * (its duration), so stylesheets write
 * `transition: scale var(--spring-tap-ms) var(--spring-tap)`.
 */
export function installSpringVars(root: HTMLElement = document.documentElement): void {
  for (const [name, curve] of Object.entries(CSS_SPRINGS)) {
    root.style.setProperty(`--spring-${name}`, curve.easing);
    root.style.setProperty(`--spring-${name}-ms`, `${curve.duration}ms`);
  }
}

/**
 * Spring height morph. Whenever `key` changes, the element animates from the
 * height it visibly had to the height its content now wants. A morph already
 * in flight is picked up from where it is, so fast typing never jumps.
 */
export function useMorph<T extends HTMLElement>(ref: RefObject<T | null>, key: unknown, curve: SpringCurve = SPRING_SHAPE): void {
  const last = useRef<number | null>(null);
  const flight = useRef<Animation | null>(null);

  useLayoutEffect(() => {
    const el = ref.current;
    if (!el) return;
    const from = flight.current ? el.getBoundingClientRect().height : last.current;
    flight.current?.cancel();
    flight.current = null;
    const to = el.getBoundingClientRect().height;
    last.current = to;
    if (from === null || Math.abs(from - to) < 1 || reducedMotion() || typeof el.animate !== 'function') return;
    const animation = el.animate({ height: [`${from}px`, `${to}px`] }, { duration: curve.duration, easing: curve.easing });
    flight.current = animation;
    const clear = () => { if (flight.current === animation) flight.current = null; };
    animation.onfinish = clear;
    animation.oncancel = clear;
  }, [ref, key, curve]);
}

/**
 * A thumb that glides between rows of a vertical list. The row matching
 * `selector` owns the `.bt-thumb` child; the edge in the direction of travel
 * leads on a fast spring and the other trails, so the thumb stretches as it moves.
 */
export function useGlide<T extends HTMLElement>(list: RefObject<T | null>, selector: string, key: unknown): void {
  const at = useRef<number | null>(null);

  useLayoutEffect(() => {
    const el = list.current;
    const thumb = el?.querySelector<HTMLElement>(':scope > .bt-thumb');
    if (!el || !thumb) return;
    const target = el.querySelector<HTMLElement>(selector);
    if (!target) {
      thumb.style.opacity = '0';
      el.removeAttribute('data-glide');
      at.current = null;
      return;
    }
    const top = target.offsetTop;
    const bottom = el.clientHeight - top - target.offsetHeight;
    const first = at.current === null;
    const down = !first && top > (at.current as number);
    const [topCurve, bottomCurve] = down ? [SPRING_TRAIL, SPRING_LEAD] : [SPRING_LEAD, SPRING_TRAIL];
    thumb.style.transition = first || reducedMotion()
      ? 'opacity .12s ease'
      : `${spring(topCurve, 'top')},${spring(bottomCurve, 'bottom')},opacity .12s ease`;
    thumb.style.top = `${top}px`;
    thumb.style.bottom = `${bottom}px`;
    thumb.style.opacity = '1';
    el.setAttribute('data-glide', '');
    at.current = top;
  }, [list, selector, key]);
}
