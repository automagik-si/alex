import { useEffect, useRef, type RefObject } from 'react';
import { createPortal } from 'react-dom';
import { reducedMotion, springEasing } from '../lib/springs';

/** What Alex is doing. The same body shows all four; it is never swapped for a spinner. */
export type OrbState = 'rest' | 'listening' | 'thinking' | 'speaking';
/** Where Alex sits: centre stage on arrival, in the header once talking, centre of the voice stage. */
export type OrbAnchor = 'hero' | 'dock' | 'voice';

type RGB = readonly [number, number, number];
interface Palette { blend: GlobalCompositeOperation; points: readonly RGB[]; core: RGB; breath: RGB; ink: number }

const PALETTES: Record<'night' | 'day', Palette> = {
  // Alexandria ivory, antique gold, and a muted rose-copper breath.
  night: { blend: 'lighter', points: [[235, 230, 218], [217, 180, 90], [208, 146, 116]], core: [245, 238, 224], breath: [176, 104, 72], ink: 1 },
  day: { blend: 'source-over', points: [[74, 54, 36], [140, 100, 32], [150, 84, 56]], core: [52, 36, 22], breath: [176, 136, 46], ink: 1.25 },
};

const TAU = Math.PI * 2;
const rand = (n: number): number => { const v = Math.sin(n * 127.1 + 311.7) * 43758.5453123; return v - Math.floor(v); };
const clamp = (v: number, lo = 0, hi = 1): number => Math.max(lo, Math.min(hi, v));

function hexToRgbTuple(hex?: string): RGB | null {
  if (!hex) return null;
  const clean = hex.trim().replace(/^#/, '');
  if (!/^[0-9a-fA-F]{6}$/.test(clean)) return null;
  return [
    parseInt(clean.slice(0, 2), 16),
    parseInt(clean.slice(2, 4), 16),
    parseInt(clean.slice(4, 6), 16),
  ] as const;
}

/**
 * The braided torus from `yours` (living-map.tsx), unchanged: thirteen turns of
 * a ring whose radius and depth braid three times, tilted slowly by `motion`.
 */
export function projectUniversePoint(index: number, count: number, motion: number, out: [number, number, number]): void {
  const theta = (index / count) * TAU * 13 + motion * 0.095;
  const v = rand(index) * TAU;
  const ring = 175 + Math.cos(theta * 3) * 46 + (rand(index + 17) - 0.5) * 31;
  const z = Math.sin(theta * 3) * 54 + Math.sin(v) * 18;
  const ox = ring * Math.cos(theta * 2);
  const oy = ring * Math.sin(theta * 2);
  const tilt = motion * 0.08;
  out[0] = ox * Math.cos(tilt) + z * Math.sin(tilt);
  out[1] = oy * 0.78 + z * 0.45;
  out[2] = v;
}

/** The silk: slightly eccentric orbits whose centres drift, so the bundle never quite repeats. */
interface Ring { r: number; squash: number; drift: number; phase: number; precess: number; turn: number; alpha: number; bold?: boolean }
const RINGS: Ring[] = [
  { r: 0.66, squash: 0.87, drift: 0.022, phase: 0.4, precess: 0.1, turn: 0.045, alpha: 0.95, bold: true },
  { r: 0.72, squash: 0.9, drift: 0.05, phase: 2.2, precess: -0.085, turn: -0.04, alpha: 0.5 },
  ...Array.from({ length: 7 }, (_, i): Ring => ({
    r: 0.83 + i * 0.024,
    squash: 0.93 + rand(i + 3) * 0.07,
    drift: 0.05 + rand(i + 9) * 0.085,
    phase: i * 2.399963 + 0.7,
    precess: (i % 2 ? -1 : 1) * (0.05 + rand(i + 21) * 0.06),
    turn: (i % 2 ? 1 : -1) * (0.025 + rand(i + 5) * 0.03),
    alpha: 0.26 + rand(i + 13) * 0.24,
  })),
];

/** The glide between anchors: slower and rounder than a control spring. */
const TRAVEL = springEasing(110, 19);
const UNIT = 250; // the torus spans roughly ±236 units
const REACH = 1.6; // how far past its own radius the silk layer may draw

interface AlexOrbProps {
  state: OrbState;
  anchor: OrbAnchor;
  /** Live audio level, 0..1, written by whoever owns the microphone or the voice. */
  level: RefObject<number>;
  /** Bump to send two hairline rings out of the presence (a verified step). */
  pulse?: number;
  /** Optional custom orb pair `[primaryHex, secondaryHex]` from active `alex.identity.v1`. */
  customOrb?: [string, string];
}

/**
 * Alex's one living presence. A Canvas2D constellation (the braided torus) sits
 * inside an SVG bundle of silk orbits. It follows whichever `[data-orb-anchor]`
 * matches `anchor` and glides between them, so the presence that greets you is
 * the same one that docks into the header and takes the voice stage.
 */
export function AlexOrb({ state, anchor, level, pulse = 0, customOrb }: AlexOrbProps) {
  const canvasRef = useRef<HTMLCanvasElement>(null);
  const silkRef = useRef<SVGSVGElement>(null);
  const live = useRef({ state, anchor, level, pulse: 0, customOrb });
  live.current.state = state;
  live.current.anchor = anchor;
  live.current.level = level;
  live.current.customOrb = customOrb;

  useEffect(() => { if (pulse > 0) live.current.pulse = 1; }, [pulse]);

  useEffect(() => {
    const canvas = canvasRef.current;
    const silk = silkRef.current;
    const ctx = canvas?.getContext('2d');
    if (!canvas || !silk || !ctx) return;
    const rings = [...silk.querySelectorAll<SVGEllipseElement>('ellipse')];

    let raf = 0, dpr = 1, last = performance.now(), clock = 0;
    let work = 0, listen = 0, speak = 0, lvl = 0, appear = 0;
    let seated: OrbAnchor | null = null, travelFrom = { x: 0, y: 0, s: 0 }, travelAt = 0;
    let cur = { x: 0, y: 0, s: 0 };
    let dirty: [number, number, number, number] | null = null;
    let signature = '';
    const anchors: Partial<Record<OrbAnchor, Element | null>> = {};
    const torus: [number, number, number] = [0, 0, 0];

    const resize = () => {
      dpr = Math.min(window.devicePixelRatio || 1, 2);
      canvas.width = Math.round(window.innerWidth * dpr);
      canvas.height = Math.round(window.innerHeight * dpr);
      dirty = null;
      signature = '';
    };
    resize();
    window.addEventListener('resize', resize);

    const find = (key: OrbAnchor): Element | null => {
      let el = anchors[key];
      if (!el || !el.isConnected) el = anchors[key] = document.querySelector(`[data-orb-anchor="${key}"]`);
      return el;
    };

    const frame = (now: number) => {
      raf = requestAnimationFrame(frame);
      const p = live.current;
      const still = reducedMotion();
      const dt = Math.min(0.1, Math.max(0, (now - last) / 1000));
      last = now;
      const ease = (from: number, to: number, rate: number) => (still ? to : from + (to - from) * (1 - Math.exp(-dt * rate)));

      work = ease(work, p.state === 'thinking' ? 1 : 0, 4);
      listen = ease(listen, p.state === 'listening' ? 1 : 0, 5);
      speak = ease(speak, p.state === 'speaking' ? 1 : 0, 5);
      const heard = clamp(p.level.current ?? 0);
      lvl = ease(lvl, heard, heard > lvl ? 24 : 7);
      appear = ease(appear, 1, 1.5);
      p.pulse = still ? 0 : Math.max(0, p.pulse - dt * 0.9);
      // Thinking is the same body at 2.2x its resting cadence (urs: `working`).
      if (!still) clock += dt * (1 + 1.2 * work);

      // Where to be: the requested anchor, reached on a spring from wherever we are.
      const el = find(p.anchor);
      if (el) {
        const rect = el.getBoundingClientRect();
        const size = Math.min(rect.width, rect.height);
        if (size > 1) {
          const target = { x: rect.left + rect.width / 2, y: rect.top + rect.height / 2, s: size };
          if (seated !== p.anchor) {
            if (seated !== null && !still && cur.s > 0) { travelFrom = { ...cur }; travelAt = now; }
            seated = p.anchor;
          }
          const t = (now - travelAt) / 1000;
          if (travelAt && t < TRAVEL.duration / 1000) {
            const k = TRAVEL.at(t);
            cur = {
              x: travelFrom.x + (target.x - travelFrom.x) * k,
              y: travelFrom.y + (target.y - travelFrom.y) * k,
              s: Math.max(8, travelFrom.s + (target.s - travelFrom.s) * k),
            };
          } else {
            travelAt = 0;
            cur = target;
          }
        }
      }
      if (cur.s <= 0) return;

      const theme = document.documentElement.dataset.theme === 'day' ? 'day' : 'night';
      if (still) {
        const next = [
          cur.x.toFixed(1),
          cur.y.toFixed(1),
          cur.s.toFixed(1),
          p.state,
          theme,
          canvas.width,
          p.customOrb?.[0] ?? '',
          p.customOrb?.[1] ?? '',
        ].join('|');
        if (next === signature) return;
        signature = next;
      }

      const basePalette = PALETTES[theme];
      const orbA = hexToRgbTuple(p.customOrb?.[0]);
      const orbB = hexToRgbTuple(p.customOrb?.[1]);
      const palette: Palette =
        orbA && orbB
          ? {
              ...basePalette,
              points: [basePalette.points[0], orbA, orbB],
              breath: theme === 'night' ? orbB : orbA,
            }
          : basePalette;
      const R = cur.s / 2;
      const breath = Math.sin(clock * 0.55);
      const voice = listen * lvl;
      const swell = 1 + 0.018 * breath + listen * (0.03 + lvl * 0.17) + speak * lvl * 0.05;
      // Small presences carry fewer orbits: a docked Alex is one bright ring and a constellation.
      const fine = clamp((cur.s - 44) / 70);

      // --- silk orbits (SVG) -------------------------------------------------
      const span = cur.s * REACH;
      silk.style.width = `${span}px`;
      silk.style.height = `${span}px`;
      silk.style.transform = `translate(${cur.x - span / 2}px, ${cur.y - span / 2}px)`;
      silk.style.opacity = String(appear);
      const hair = clamp(cur.s / 230, 0.55, 0.85);
      for (let i = 0; i < rings.length; i++) {
        const ring = RINGS[i];
        const node = rings[i];
        const a = ring.phase + clock * ring.precess;
        const wave = Math.sin(clock * 4.2 - i * 0.85);
        const reach = ring.bold
          ? swell * (1 + speak * lvl * 0.05)
          : swell * (1 + speak * 0.03 * wave * (0.45 + lvl)) * (0.9 + 0.1 * appear);
        // Docked, the bright orbit opens up to frame the constellation on its own.
        const rx = (ring.bold ? ring.r + (0.92 - ring.r) * (1 - fine) : ring.r) * 100 * reach;
        const squash = ring.bold ? ring.squash + 0.09 * (1 - fine) - 0.05 * work * Math.sin(clock * 1.7) : ring.squash;
        node.setAttribute('rx', rx.toFixed(2));
        node.setAttribute('ry', (rx * squash).toFixed(2));
        node.setAttribute(
          'transform',
          `translate(${(Math.cos(a) * ring.drift * 100).toFixed(2)} ${(Math.sin(a) * ring.drift * 80).toFixed(2)}) rotate(${((ring.phase + clock * ring.turn) * 57.3).toFixed(2)})`,
        );
        const lit = ring.alpha * (1 + 0.28 * work + voice * 0.7) + speak * 0.3 * Math.max(0, wave) * (0.5 + lvl * 0.5);
        node.style.opacity = String(clamp(lit * (ring.bold ? 1 : i === 1 ? 0.35 + 0.65 * fine : fine)));
        node.style.strokeWidth = String(ring.bold ? clamp(cur.s / 105, 1.05, 1.7) : hair);
      }

      // --- constellation (Canvas2D) -----------------------------------------
      ctx.setTransform(dpr, 0, 0, dpr, 0, 0);
      if (dirty) ctx.clearRect(dirty[0], dirty[1], dirty[2], dirty[3]);
      const pad = R * 2 + 4;
      dirty = [Math.floor(cur.x - pad), Math.floor(cur.y - pad), Math.ceil(pad * 2), Math.ceil(pad * 2)];
      ctx.globalCompositeOperation = palette.blend;

      // The breath: a soft warm body the rings and points sit in.
      const [br, bg, bb] = palette.breath;
      const warmth = (theme === 'night' ? 0.2 : 0.1) + voice * 0.16 + speak * (0.06 + lvl * 0.1) + work * 0.05;
      const body = ctx.createRadialGradient(cur.x, cur.y, 0, cur.x, cur.y, R * 1.25 * swell);
      body.addColorStop(0, `rgba(${br},${bg},${bb},${warmth * appear})`);
      body.addColorStop(0.55, `rgba(${br},${bg},${bb},${warmth * 0.42 * appear})`);
      body.addColorStop(1, `rgba(${br},${bg},${bb},0)`);
      ctx.fillStyle = body;
      ctx.beginPath();
      ctx.arc(cur.x, cur.y, R * 1.25 * swell, 0, TAU);
      ctx.fill();

      const count = cur.s < 72 ? 150 : 420;
      const k = (R * (0.56 + 0.2 * (1 - fine)) * swell) / UNIT;
      const grain = clamp(R / 84, 0.62, 1.2);
      const glow = (0.5 + 0.38 * work + 0.3 * voice + 0.22 * speak * (0.4 + lvl)) * appear * palette.ink;
      for (let tone = 0; tone < 3; tone++) {
        const [r, g, b] = palette.points[tone];
        ctx.fillStyle = `rgb(${r},${g},${b})`;
        for (let i = tone; i < count; i += 3) {
          projectUniversePoint(i, count, clock, torus);
          const depth = 0.28 + rand(i + 11) * 0.67;
          const size = (0.7 + rand(i + 15) * 0.6 + (i % 23 === 0 ? 0.5 : 0)) * grain * (1 + Math.sin(clock * 0.65 + i) * 0.12);
          ctx.globalAlpha = clamp(depth * glow);
          ctx.beginPath();
          ctx.arc(cur.x + torus[0] * k, cur.y + torus[1] * k, size * 0.62, 0, TAU);
          ctx.fill();
        }
      }

      // The still point at the centre.
      const [cr, cg, cb] = palette.core;
      const dot = Math.max(0.9, R * 0.024) * (1 + 0.25 * voice + 0.2 * speak * lvl);
      const halo = ctx.createRadialGradient(cur.x, cur.y, 0, cur.x, cur.y, dot * 6);
      halo.addColorStop(0, `rgba(${cr},${cg},${cb},${(theme === 'night' ? 0.42 : 0.14) * appear})`);
      halo.addColorStop(1, `rgba(${cr},${cg},${cb},0)`);
      ctx.globalAlpha = 1;
      ctx.fillStyle = halo;
      ctx.beginPath();
      ctx.arc(cur.x, cur.y, dot * 6, 0, TAU);
      ctx.fill();
      ctx.fillStyle = `rgba(${cr},${cg},${cb},${appear})`;
      ctx.beginPath();
      ctx.arc(cur.x, cur.y, dot, 0, TAU);
      ctx.fill();

      // A verified step: two hairlines leave the presence.
      if (p.pulse > 0.01) {
        const [r, g, b] = palette.points[1];
        ctx.lineWidth = 1;
        for (let i = 0; i < 2; i++) {
          const out = clamp(1 - p.pulse + i * 0.14);
          ctx.strokeStyle = `rgba(${r},${g},${b},${(1 - out) * 0.5})`;
          ctx.beginPath();
          ctx.arc(cur.x, cur.y, R * (1.02 + out * 0.85), 0, TAU);
          ctx.stroke();
        }
      }
      ctx.globalCompositeOperation = 'source-over';
    };

    raf = requestAnimationFrame(frame);
    return () => {
      cancelAnimationFrame(raf);
      window.removeEventListener('resize', resize);
    };
  }, []);

  return createPortal(
    <div className="presence-layer" aria-hidden="true">
      <canvas ref={canvasRef} />
      <svg ref={silkRef} className="silk" viewBox="-160 -160 320 320" focusable="false">
        <defs>
          <linearGradient id="silk-bold" gradientUnits="userSpaceOnUse" x1="-78" y1="-58" x2="74" y2="70">
            <stop offset="0" className="silk-rose" />
            <stop offset="0.55" className="silk-gold" />
            <stop offset="1" className="silk-ivory" />
          </linearGradient>
        </defs>
        {RINGS.map((ring, i) => (
          <ellipse key={i} className={ring.bold ? 'silk-ring is-bold' : i % 2 ? 'silk-ring is-rose' : 'silk-ring'} cx="0" cy="0" rx={ring.r * 100} ry={ring.r * 100 * ring.squash} />
        ))}
      </svg>
    </div>,
    document.body,
  );
}
