// Generated from src/client by `npm run build` (scripts/build-client.mjs). Do not edit by hand.
window.__ModuleLoader__.load({
  id: '@automagik/alex-harness-dsh',
  factory: (require) => {
const module = { exports: {} }
var __defProp = Object.defineProperty;
var __getOwnPropDesc = Object.getOwnPropertyDescriptor;
var __getOwnPropNames = Object.getOwnPropertyNames;
var __hasOwnProp = Object.prototype.hasOwnProperty;
var __export = (target, all) => {
  for (var name in all)
    __defProp(target, name, { get: all[name], enumerable: true });
};
var __copyProps = (to, from, except, desc) => {
  if (from && typeof from === "object" || typeof from === "function") {
    for (let key of __getOwnPropNames(from))
      if (!__hasOwnProp.call(to, key) && key !== except)
        __defProp(to, key, { get: () => from[key], enumerable: !(desc = __getOwnPropDesc(from, key)) || desc.enumerable });
  }
  return to;
};
var __toCommonJS = (mod) => __copyProps(__defProp({}, "__esModule", { value: true }), mod);

// src/client/index.jsx
var index_exports = {};
__export(index_exports, {
  CAPABILITIES_PANEL_ID: () => CAPABILITIES_PANEL_ID,
  PKG_ID: () => PKG_ID,
  TAB_IDS: () => TAB_IDS,
  TAB_KINDS: () => TAB_KINDS,
  apply: () => apply,
  inject: () => inject
});
module.exports = __toCommonJS(index_exports);
var import_react3 = require("react");

// src/client/ui.jsx
var import_react = require("react");
var import_jsx_runtime = require("react/jsx-runtime");
var BASE_CSS = `
.alex-ui{--alex-fg:light-dark(#0c2630,#e4f4f2);--alex-muted:light-dark(#4f636c,#9db1b8);--alex-faint:light-dark(#7d8d94,#6c8088);
 --alex-line:light-dark(rgba(12,38,48,.11),rgba(228,244,242,.09));--alex-soft:light-dark(rgba(12,38,48,.035),rgba(228,244,242,.035));
 --alex-hover:light-dark(rgba(12,38,48,.06),rgba(228,244,242,.06));--alex-accent:light-dark(#08808f,#62e6f2);
 --alex-ok:light-dark(#1b7a4a,#74e3a9);--alex-warn:light-dark(#995600,#ffc56e);--alex-bad:light-dark(#b0281f,#ff9584);
 --alex-mono:"SF Mono",ui-monospace,Menlo,monospace;--alex-ease:cubic-bezier(.2,.7,.2,1);
 color:var(--alex-fg);font-size:13px;line-height:1.5;-webkit-font-smoothing:antialiased;box-sizing:border-box;height:100%;overflow:auto}
.alex-ui *,.alex-ui *::before,.alex-ui *::after{box-sizing:border-box}
.alex-ui :focus-visible{outline:2px solid var(--alex-accent);outline-offset:2px;border-radius:6px}
.alex-ui button{font:inherit;color:inherit}
.alex-muted{color:var(--alex-muted)}
.alex-faint{color:var(--alex-faint)}
.alex-num{font-variant-numeric:tabular-nums}
.alex-mono{font-family:var(--alex-mono);font-size:11px;line-height:1.45;overflow-wrap:anywhere}
.alex-dot{display:inline-block;width:7px;height:7px;border-radius:50%;background:var(--alex-faint);flex:none;vertical-align:middle}
.alex-dot[data-tone=ok]{background:var(--alex-ok)}
.alex-dot[data-tone=warn]{background:var(--alex-warn)}
.alex-dot[data-tone=bad]{background:var(--alex-bad)}
.alex-dot[data-tone=accent]{background:var(--alex-accent)}
.alex-dot[data-pulse=true]{animation:alex-pulse 2.4s var(--alex-ease) infinite}
@keyframes alex-pulse{0%,100%{box-shadow:0 0 0 0 color-mix(in oklab,currentColor 0%,transparent)}50%{box-shadow:0 0 0 4px color-mix(in oklab,var(--alex-ok) 18%,transparent)}}
.alex-fold{border-top:1px solid var(--alex-line)}
.alex-fold-head{all:unset;box-sizing:border-box;display:flex;align-items:center;gap:8px;width:100%;padding:9px 2px;cursor:pointer;color:var(--alex-muted);font-size:12.5px;border-radius:6px}
.alex-fold-head:hover{color:var(--alex-fg)}
.alex-fold-head:focus-visible{outline:2px solid var(--alex-accent);outline-offset:1px}
.alex-chev{width:12px;height:12px;flex:none;transition:transform .2s var(--alex-ease)}
.alex-fold-head[aria-expanded=true] .alex-chev{transform:rotate(90deg)}
.alex-fold-body{display:grid;grid-template-rows:0fr;transition:grid-template-rows .22s var(--alex-ease)}
.alex-fold-body[data-open=true]{grid-template-rows:1fr}
.alex-fold-body>div{overflow:hidden;min-height:0}
.alex-fold-inner{padding:0 2px 12px}
.alex-facts{display:grid;grid-template-columns:auto 1fr;gap:5px 14px;margin:0}
.alex-facts dt{color:var(--alex-muted)}
.alex-facts dd{margin:0}
.alex-crash{padding:16px;color:var(--alex-muted)}
@media (prefers-reduced-motion: reduce){.alex-ui *,.alex-ui *::before,.alex-ui *::after{transition:none!important;animation:none!important}}
`;
var Boundary = class extends import_react.Component {
  constructor(props) {
    super(props);
    this.state = { error: null };
  }
  static getDerivedStateFromError(error) {
    return { error };
  }
  componentDidCatch(error) {
    console.error(`[${this.props.name ?? "alex"}] the tab failed to draw`, error);
  }
  render() {
    if (!this.state.error) return this.props.children;
    return /* @__PURE__ */ (0, import_jsx_runtime.jsx)("div", { className: "alex-ui", children: /* @__PURE__ */ (0, import_jsx_runtime.jsx)("div", { className: "alex-crash", role: "alert", children: "This tab hit a problem and stopped drawing. Reopen it to try again." }) });
  }
};
function guarded(name, Body) {
  const Guarded = (props) => /* @__PURE__ */ (0, import_jsx_runtime.jsx)(Boundary, { name, children: /* @__PURE__ */ (0, import_jsx_runtime.jsx)(Body, { ...props }) });
  Guarded.displayName = `Guarded(${name})`;
  return Guarded;
}
function useNow(ms = 1e3) {
  const [now, setNow] = (0, import_react.useState)(() => Date.now());
  (0, import_react.useEffect)(() => {
    let t = null;
    const run = () => {
      clearInterval(t);
      if (document.visibilityState === "hidden") return;
      setNow(Date.now());
      t = setInterval(() => setNow(Date.now()), ms);
    };
    run();
    document.addEventListener("visibilitychange", run);
    return () => {
      clearInterval(t);
      document.removeEventListener("visibilitychange", run);
    };
  }, [ms]);
  return now;
}
var clock = (at2) => new Date(at2).toLocaleTimeString([], { hour: "2-digit", minute: "2-digit" });
var clockS = (at2) => new Date(at2).toLocaleTimeString([], { hour: "2-digit", minute: "2-digit", second: "2-digit" });
var Dot = ({ tone = "neutral", pulse = false, label }) => /* @__PURE__ */ (0, import_jsx_runtime.jsx)("span", { className: "alex-dot", "data-tone": tone, "data-pulse": pulse, role: label ? "img" : void 0, "aria-label": label, "aria-hidden": label ? void 0 : true });

// src/call-view.js
var LEASE_MS = 1e4;

// src/avatar.js
var HIDDEN_READ_MS = LEASE_MS - 2e3;
var FPS = { active: 30, calm: 8, rest: 0, still: 0 };
function sceneFor(view, voice) {
  const pose = view?.pose ?? "unknown";
  const speech = view?.layers?.speech?.state ?? "unknown";
  const actual = voice?.actual ?? "unknown";
  const s = (form, face, motion, dim, density, status, extra = {}) => ({ form, face, motion, dim, density, status, tint: null, pose, label: status, because: view?.because ?? "", ...extra });
  let scene;
  if (pose === "unknown") scene = s("scatter", null, "still", 0.5, 0.6, `Unknown: ${view?.because ?? "no presence"}`, { tint: "grey" });
  else if (actual === "unknown") scene = s("scatter", null, "still", 0.5, 0.6, `Unknown: ${voice?.title || "no fresh voice receipt from the host"}`, { tint: "grey" });
  else if (pose === "wince") scene = s("fault", "wince", "active", 1, actual === "active" ? 1 : 0.6, `Fault: ${view.because}`, { tint: "warm" });
  else if (actual === "starting") scene = s("gather", null, "active", 0.8, 0.85, "Voice waking: the dust gathers");
  else if (actual === "ending") scene = s("disperse", null, "active", 0.55, 0.5, "Voice going to sleep: the dust disperses");
  else if (actual === "off" || actual === "error") {
    const rest = pose === "asleep" ? "settle" : pose === "sleepy" ? "slow" : pose === "pending" ? "orbit" : "drift";
    const what2 = pose === "pending" ? "a typed request is open (pending, not thinking)" : "Unfold stays on; typed chat works";
    scene = s(rest, null, pose === "pending" ? "calm" : "rest", 0.42, 0.35, `Voice asleep · ${what2}`);
  } else if (pose === "speaking") scene = s("face", "speak", "active", 1, 1, "Voice awake · speaking (device-rendered audio reported by the host)");
  else if (speech === "candidate") scene = s("face", "listen", "active", 1.05, 1, "Voice awake · speech candidate (the provider transcribed input; not proof anyone spoke to Unfold)");
  else if (pose === "pending") scene = s("orbit", null, "calm", 0.9, 1, "Voice awake · pending: a request is open (not thinking)");
  else if (pose === "sleepy") scene = s("slow", null, "rest", 0.6, 0.9, "Voice awake · resting (idle 2+ min); the mic glyph says what the mic is");
  else if (pose === "asleep") scene = s("settle", null, "rest", 0.4, 0.9, "Voice awake · resting (idle 10+ min); the mic glyph says what the mic is");
  else scene = s("drift", null, "rest", 0.85, 1, "Voice awake · idle, waiting for the next event");
  scene.key = [scene.form, scene.face, scene.tint, scene.dim, scene.density, scene.motion].join("|");
  return scene;
}
var GRAINS_PER_CP = 100;
var levelOf = (cp) => Math.max(1, 1 + Math.floor((cp - 100) / 10));
var coloursOf = (level) => Math.min(10, 1 + Math.floor((level - 1) / 10));
var CP_PREVIEW = Object.freeze({ cp: 100, level: levelOf(100), stage: "Seed", colours: coloursOf(levelOf(100)), preview: true });
function grainBudget(cssWidth, cssHeight, cp = CP_PREVIEW.cp) {
  const cap = Math.max(2e4, Math.min(4e4, Math.round(Math.max(0, cssWidth) * Math.max(0, cssHeight) / 4)));
  return { cap, grains: Math.min(cp * GRAINS_PER_CP, cap) };
}
function presenceWords(view, voice) {
  const pose = view?.pose ?? "unknown";
  const request = view?.layers?.request;
  if (pose === "unknown") {
    if (view?.layers === null || view?.layers === void 0) return { line: "Reconnecting…", tone: "faint" };
    if (request?.state === "unknown" && view.layers.link?.state === "live") return { line: "Catching up…", tone: "faint" };
    return { line: "Can't see what Alex is doing right now", tone: "faint" };
  }
  if (pose === "wince") return { line: "Something went wrong. See below.", tone: "warn" };
  if (pose === "speaking") return { line: "Speaking", tone: "accent" };
  if (pose === "pending") return { line: /\breply \S+ started/.test(request?.label ?? "") ? "Replying…" : "Got a message, no reply yet", tone: "accent" };
  if (voice?.mute?.state === "muted" && voice.actual === "active") return { line: "Your microphone is muted", tone: "warn" };
  if (pose === "sleepy" || pose === "asleep") return { line: "Quiet for a while", tone: "faint" };
  if (voice?.actual === "off" || voice?.actual === "error") return { line: "You can still type to Alex", tone: "faint" };
  return null;
}
var MIC_WORDS = { muted: "Muted", unmuted: "Not muted", not_muted: "Not muted", muting: "Muting…", unmuting: "Unmuting…", off: "Off (voice asleep)", unknown: "Not sure" };
function presenceFacts(view, voice) {
  const link = view?.layers?.link?.state;
  const audio = view?.layers?.audio?.state;
  const request = view?.layers?.request?.state;
  const faults = view?.faults ?? [];
  const micState = voice?.mute?.state && voice.mute.state !== "unknown" ? voice.mute.state : view?.layers?.mic?.state ?? "unknown";
  return [
    ["Connection", link === "live" ? "Connected" : view?.layers ? "Not connected right now" : "Not sure (reconnecting)"],
    ["Voice", voice?.read ? `${voice.word[0].toUpperCase()}${voice.word.slice(1)}${voice.reason ? ` (${voice.reason})` : ""}` : "Checking…"],
    ["Microphone", voice?.actual === "off" && micState !== "muted" ? "Closed (voice asleep)" : MIC_WORDS[micState] ?? "Not sure"],
    ["Right now", request === "pending" ? "Handling a message" : request === "none" ? "Nothing open" : "Not sure"],
    ["Sound out", audio === "rendering" ? "Playing a reply" : audio === "quiet" ? "Nothing playing" : "Not reported to this tab"],
    ["Problems", faults.length ? `${faults.length} recent: ${faults.at(-1).summary}` : "None seen"]
  ];
}

// src/client/dust-renderer.js
var DEBUG = globalThis.__unfoldAvatar ??= { live: 0, created: 0, frames: 0, rafs: 0, timeouts: 0, observers: 0 };
var HY = 40;
var EY = -24;
var EX = 46;
var MY = 38;
var FACE = 0.9;
function line(pts, width = 2, taper = false) {
  const L = [0];
  for (let i = 1; i < pts.length; i++) L.push(L[i - 1] + Math.hypot(pts[i][0] - pts[i - 1][0], pts[i][1] - pts[i - 1][1]));
  const total = L[L.length - 1] || 1;
  return (u, rr) => {
    const d = u * total;
    let lo = 0, hi = L.length - 1;
    while (hi - lo > 1) {
      const m = lo + hi >> 1;
      if (L[m] < d) lo = m;
      else hi = m;
    }
    const a = pts[lo], b = pts[hi], f = (d - L[lo]) / (L[hi] - L[lo] || 1);
    const dx = b[0] - a[0], dy = b[1] - a[1], len = Math.hypot(dx, dy) || 1;
    const w = taper ? width * (0.25 + Math.sin(Math.PI * u) * 0.75) : width;
    return [a[0] + dx * f - dy / len * rr * w, a[1] + dy * f + dx / len * rr * w];
  };
}
var ring = (cx, cy, rx, ry, width = 2) => (u, rr) => {
  const a = u * Math.PI * 2;
  return [cx + Math.cos(a) * (rx + rr * width), cy + Math.sin(a) * (ry + rr * width)];
};
var fill = (cx, cy, rx, ry) => (u, rr) => {
  const a = u * Math.PI * 2, r = Math.sqrt(Math.abs(rr));
  return [cx + Math.cos(a) * rx * r, cy + Math.sin(a) * ry * r];
};
var both = (a, b) => (u, rr) => u < 0.5 ? a(u * 2, rr) : b(u * 2 - 1, rr);
var arc = (cx, cy, w, bend, n = 14) => Array.from({ length: n + 1 }, (_, i) => {
  const x = -w + 2 * w * i / n, q = x / w;
  return [cx + x, cy + bend * (1 - q * q)];
});
var place = (fn, s, dx, dy) => (u, rr) => {
  const p = fn(u, rr);
  return [p[0] * s + dx, p[1] * s + dy];
};
var keyed = (fn, key) => (fn.key = key, fn);
function eyes(kind) {
  const L = -EX, R = EX;
  const raw = {
    open: () => both(fill(L, EY, 11, 15), fill(R, EY, 11, 15)),
    happy: () => both(line(arc(L, EY + 5, 22, -12), 5.5, true), line(arc(R, EY + 5, 22, -12), 5.5, true)),
    wince: () => both(line([[L - 15, EY - 12], [L + 12, EY], [L - 15, EY + 12]], 3), line([[R + 15, EY - 12], [R - 12, EY], [R + 15, EY + 12]], 3))
  }[kind]();
  return keyed(place(raw, FACE, 0, 24 - EY * FACE), `e:${kind}`);
}
function mouth(kind, amp = 0) {
  const raw = {
    smile: () => line(arc(0, MY, 42, 16), 5.5, true),
    speak: () => ring(0, MY + 5, 20 + amp * 5, 4 + amp * 18, 2.6),
    zigzag: () => line([[-30, MY + 8], [-15, MY], [0, MY + 10], [15, MY], [30, MY + 8]], 2.4)
  }[kind]();
  return keyed(place(raw, FACE, 0, 92 - MY * FACE), `m:${kind}:${kind === "speak" ? amp.toFixed(2) : ""}`);
}
var orbitRing = (t) => keyed(ring(0, HY, 118 + Math.sin(t * 2) * 4, 140 + Math.sin(t * 2) * 3, 4), `s:orbit:${t.toFixed(2)}`);
function expressionOf(scene, t, amp) {
  const X = { eyes: null, mouth: null, sym: null, cloud: "drift", dim: scene.dim, tint: scene.tint, jitter: 0 };
  switch (scene.form) {
    case "scatter":
      X.cloud = "scatter";
      break;
    case "gather":
      X.cloud = "gather";
      break;
    case "disperse":
      X.cloud = "disperse";
      break;
    case "slow":
      X.cloud = "slow";
      break;
    case "settle":
      X.cloud = "settle";
      break;
    case "orbit":
      X.cloud = "orbit";
      X.sym = orbitRing(t);
      break;
    case "fault":
      X.jitter = 2;
      break;
    default:
      X.cloud = "drift";
  }
  if (scene.face === "listen") {
    X.eyes = eyes("open");
    X.mouth = mouth("smile");
  } else if (scene.face === "speak") {
    X.eyes = eyes("happy");
    X.mouth = mouth("speak", amp);
  } else if (scene.face === "wince") {
    X.eyes = eyes("wince");
    X.mouth = mouth("zigzag");
  }
  return X;
}
var CYAN = [95, 243, 255];
var GREY = [150, 140, 175];
var WARM = [255, 120, 80];
var GROUP_NAMES = ["eyes", "mouth", "sym", "line", "orb", "cloud"];
var SHARES = [0.1, 0.08, 0.12, 0.17, 0.1, 0.43];
var NU = 512;
var NR = 9;
var STAT = 8;
var clamp = (v, a, b) => v < a ? a : v > b ? b : v;
var sstep = (a, b, v) => {
  const t = clamp((v - a) / (b - a), 0, 1);
  return t * t * (3 - 2 * t);
};
function hash2(a, b) {
  let n = Math.imul(a, 374761393) + Math.imul(b, 668265263) | 0;
  n = Math.imul(n ^ n >>> 13, 1274126177);
  return ((n ^ n >>> 16) >>> 0) / 4294967296;
}
function vnoise(x, y) {
  const xi = Math.floor(x), yi = Math.floor(y), u = x - xi, v = y - yi, su = u * u * (3 - 2 * u), sv = v * v * (3 - 2 * v);
  const a = hash2(xi, yi), b = hash2(xi + 1, yi), c = hash2(xi, yi + 1), d = hash2(xi + 1, yi + 1);
  return (a + (b - a) * su) * (1 - sv) + (c + (d - c) * su) * sv;
}
var fbm = (x, y) => (vnoise(x, y) * 0.5 + vnoise(x * 2 + 5.3, y * 2 + 1.7) * 0.25 + vnoise(x * 4 + 11.1, y * 4 + 7.9) * 0.125) / 0.875;
var WAVES = [[180, 10, 0.21, 0.9], [120, 7, 1.9, -0.6], [260, 8, 3.7, 0.4], [90, 4, 5.1, 1.1]].map(([lam, disp, dir, w]) => {
  const k = 6.283 / lam;
  return { kx: Math.cos(dir) * k, ky: Math.sin(dir) * k, A: disp / k, w: w * 0.25, p: dir * 3 };
});
var GX = 33;
var GY = 43;
var MODES = { drift: 0, scatter: 1, settle: 2, gather: 3, slow: 4, orbit: 5, disperse: 6 };
function makeDust(cap) {
  const F = () => new Float32Array(cap);
  const px = F(), py = F(), vx = F(), vy = F(), hx = F(), hy = F(), ha = F(), hr = F(), ph = F(), fu = F(), fr = F(), dz = F();
  const iu = new Uint16Array(cap), jr = new Uint8Array(cap), grp = new Uint8Array(cap), alt = new Uint8Array(cap);
  const pos = new Float32Array(cap * 2), stat = new Float32Array(cap * STAT);
  const curlX = new Float32Array(GX * GY), curlY = new Float32Array(GX * GY);
  const cum = [];
  SHARES.reduce((a, v, k) => cum[k] = a + v, 0);
  for (let i = 0; i < cap; i++) {
    const q = (i * 0.6180339887498949 + 0.31) % 1;
    let g = 0;
    while (g < 5 && q >= cum[g]) g++;
    grp[i] = g;
    let a = 0, r = 0, x = 0, y = 0;
    for (let t = 0; t < 8; t++) {
      a = Math.random() * 6.283;
      r = Math.pow(Math.random(), 0.6);
      x = Math.cos(a) * r * 145;
      y = Math.sin(a) * r * 195;
      if (Math.random() < 0.18 + 0.82 * sstep(0.36, 0.68, fbm(x / 36 + 3.7, y / 36 + 9.2))) break;
    }
    ha[i] = a;
    hr[i] = r;
    hx[i] = x;
    hy[i] = y;
    const u = Math.random(), rr = (Math.random() * 2 - 1) * (Math.random() < 0.18 ? 1.5 : 1);
    const tu = u * (NU - 1);
    iu[i] = Math.min(NU - 2, Math.floor(tu));
    fu[i] = tu - iu[i];
    const tr = (rr + 1) * 0.5 * (NR - 1);
    jr[i] = clamp(Math.floor(tr), 0, NR - 2);
    fr[i] = tr - jr[i];
    px[i] = pos[2 * i] = x;
    py[i] = pos[2 * i + 1] = y;
    ph[i] = Math.random() * 6.283;
    alt[i] = Math.random() < 0.04 ? 1 : 0;
    const lr = Math.random(), layer = lr < 0.62 ? 0 : lr < 0.94 ? 1 : 2;
    dz[i] = [0.7, 1, 1.6][layer];
    const k = i * STAT;
    stat[k] = g;
    stat[k + 1] = Math.random();
    stat[k + 2] = ph[i];
    stat[k + 3] = 0.5 + Math.pow(Math.random(), 2.2);
    stat[k + 4] = 0.45 + Math.random() * 0.55;
    stat[k + 5] = layer;
    stat[k + 6] = 1 - 0.7 * clamp((r - 0.8) / 0.2, 0, 1);
    stat[k + 7] = -1;
  }
  const luts = GROUP_NAMES.slice(0, 5).map(() => new Float32Array(NU * NR * 2)), seams = luts.map(() => new Uint8Array(NU));
  const keys = new Array(5).fill(null), act = new Array(6).fill(null), actS = new Array(6).fill(null);
  function buildLUT(fn, L, S) {
    for (let i = 0; i < NU; i++) {
      const u = i / (NU - 1);
      for (let j = 0; j < NR; j++) {
        const p = fn(u, -1 + 2 * j / (NR - 1)), o = (i * NR + j) * 2;
        L[o] = p[0];
        L[o + 1] = p[1];
      }
    }
    const mid = NR - 1 >> 1;
    for (let i = 0; i < NU - 1; i++) {
      const o = (i * NR + mid) * 2, n2 = o + NR * 2, dx = L[n2] - L[o], dy = L[n2 + 1] - L[o + 1];
      S[i] = dx * dx + dy * dy > 36 ? 1 : 0;
    }
  }
  function buildCurl(sec) {
    for (let j = 0; j < GY; j++) for (let i = 0; i < GX; i++) {
      const x = -160 + i * 10, y = -210 + j * 10;
      let dx = 0, dy = 0;
      for (const v of WAVES) {
        const c = v.A * Math.cos(v.kx * x + v.ky * y + v.w * sec + v.p);
        dx += c * v.ky;
        dy -= c * v.kx;
      }
      curlX[j * GX + i] = dx;
      curlY[j * GX + i] = dy;
    }
  }
  let rs = 625341585;
  const RND = 23283064365386963e-26;
  return {
    cap,
    pos,
    stat,
    /** Step the first n grains toward the expression's targets; `still` snaps them (reduced motion). */
    step(X, n, sec, dt, still) {
      for (let g = 0; g < 5; g++) {
        const fn = X[GROUP_NAMES[g]];
        if (!fn) {
          act[g] = null;
          continue;
        }
        if (!fn.key || fn.key !== keys[g]) {
          buildLUT(fn, luts[g], seams[g]);
          keys[g] = fn.key || null;
        }
        act[g] = luts[g];
        actS[g] = seams[g];
      }
      const k = still ? 1 : 0.075, damp = still ? 0 : 0.8, f60 = dt * 60;
      const breathe = still ? 0 : Math.sin(sec * 1.5) * 1.6;
      const jit = X.jitter && !still ? X.jitter * 4 : 0;
      const mode = MODES[X.cloud] || 0;
      const spin = still ? 0 : sec * (mode === 4 ? 0.012 : mode === 5 ? 0.16 : 0.035);
      const flow = !still && (mode === 0 || mode === 4 || mode === 5), flowAmt = mode === 4 ? 0.4 : 1;
      if (flow) buildCurl(sec);
      for (let i = 0; i < n; i++) {
        const L = act[grp[i]];
        let tx, ty;
        if (L) {
          const S = actS[grp[i]], a = iu[i], q = fr[i];
          let f = fu[i];
          if (S[a]) f = f < 0.5 ? 0 : 1;
          const b0 = (a * NR + jr[i]) * 2, b1 = b0 + NR * 2;
          const x0 = L[b0] + (L[b0 + 2] - L[b0]) * q, y0 = L[b0 + 1] + (L[b0 + 3] - L[b0 + 1]) * q;
          const x1 = L[b1] + (L[b1 + 2] - L[b1]) * q, y1 = L[b1 + 1] + (L[b1 + 3] - L[b1 + 1]) * q;
          tx = x0 + (x1 - x0) * f;
          ty = y0 + (y1 - y0) * f + breathe;
          if (alt[i] && !still) {
            tx += Math.sin(sec * 2 + ph[i]) * 6;
            ty += Math.cos(sec * 1.7 + ph[i]) * 6;
          }
        } else if (mode === 1) {
          const j = still ? 0 : Math.sin(sec * 4 + ph[i] * 9) * 6;
          tx = hx[i] * 1.03 + j;
          ty = hy[i] * 1.02 - j;
        } else if (mode === 2) {
          tx = hx[i] * 1.02;
          ty = 182 + Math.abs(hy[i]) * 0.06 - hr[i] * 14;
        } else if (mode === 3) {
          const a2 = (ha[i] + spin * (1.3 - hr[i])) * 2, r = hr[i] * 0.45;
          tx = Math.cos(a2) * r * 150;
          ty = HY * 0.8 + Math.sin(a2) * r * 170;
        } else if (mode === 6) {
          tx = hx[i] * 1.45 + Math.cos(ha[i]) * 30;
          ty = hy[i] * 1.3 + Math.sin(ha[i]) * 30;
        } else {
          const a2 = ha[i] + spin * (1.3 - hr[i]) * dz[i];
          tx = Math.cos(a2) * hr[i] * 145;
          ty = Math.sin(a2) * hr[i] * 195 + (mode === 4 ? 10 : 0);
          if (flow) {
            const gx = clamp((tx + 160) / 10, 0, GX - 1.001), gy = clamp((ty + 210) / 10, 0, GY - 1.001), ci = gx | 0, cj = gy | 0, u = gx - ci, v = gy - cj;
            const o = cj * GX + ci, s = dz[i] * flowAmt;
            tx += ((curlX[o] * (1 - u) + curlX[o + 1] * u) * (1 - v) + (curlX[o + GX] * (1 - u) + curlX[o + GX + 1] * u) * v) * s;
            ty += ((curlY[o] * (1 - u) + curlY[o + 1] * u) * (1 - v) + (curlY[o + GX] * (1 - u) + curlY[o + GX + 1] * u) * v) * s;
          }
        }
        if (jit) {
          rs = Math.imul(rs, 1664525) + 1013904223 | 0;
          tx += rs * RND * jit;
          rs = Math.imul(rs, 1664525) + 1013904223 | 0;
          ty += rs * RND * jit;
        }
        let x, y;
        if (still) {
          x = tx;
          y = ty;
        } else {
          rs = Math.imul(rs, 1664525) + 1013904223 | 0;
          const nx = rs * RND * 0.3;
          rs = Math.imul(rs, 1664525) + 1013904223 | 0;
          const ny = rs * RND * 0.3;
          const nvx = (vx[i] + (tx - px[i]) * k) * damp + nx, nvy = (vy[i] + (ty - py[i]) * k) * damp + ny;
          vx[i] = nvx;
          vy[i] = nvy;
          x = px[i] + nvx * f60;
          y = py[i] + nvy * f60;
        }
        x = x < -148 ? -148 : x > 148 ? 148 : x;
        y = y < -198 ? -198 : y > 198 ? 198 : y;
        px[i] = x;
        py[i] = y;
        pos[2 * i] = x;
        pos[2 * i + 1] = y;
      }
    },
    formed(g) {
      return !!act[g];
    }
  };
}
var GAINS = [0.62, 0.62, 0.6, 0.6, 0, 0.42];
var granOf = (n) => clamp(Math.pow(4e4 / Math.max(1, n), 0.35), 0.8, 2.2);
var energyOf = (n) => clamp(Math.pow(6e4 / Math.max(1, n), 0.3), 0.7, 1.8);
var VS_PTS = `
  precision highp float;
  attribute vec2 aPos; attribute vec4 aInfo; attribute vec4 aA;
  uniform vec2 uScale; uniform float uFormed[6]; uniform float uGain[6];
  uniform float uTint, uDim, uStill, uSec, uPx, uGran, uEnergy; uniform vec3 uCol;
  varying vec3 vCol; varying float vA, vSize, vSig;
  void main() {
    int gi = int(aInfo.x + 0.5);
    float hue = aInfo.y, ph = aInfo.z, layer = aA.y;
    float formed = 0.0, gain = 0.0;
    for (int k = 0; k < 6; k++) if (k == gi) { formed = uFormed[k]; gain = uGain[k]; }
    vec3 col;
    if (uTint > 0.5 && uTint < 1.5) col = uCol * (0.85 + 0.3 * hue);
    else if (formed > 0.5 && uTint > 1.5) col = vec3(1.0, 0.471, 0.314);
    else col = formed > 0.5 ? uCol : uCol * mix(0.55, 1.15, hue);
    float tw = 1.0;
    if (uStill < 0.5) tw = 0.6 + 0.4 * sin(uSec * (1.2 + fract(ph * 7.31) * 4.5) + ph * 3.0);
    float a, s;
    if (formed > 0.5) { a = aA.x * gain; s = aInfo.w * uGran; }
    else {
      a = aA.x * aA.z * uGain[5] * (layer < 0.5 ? 0.5 : (layer < 1.5 ? 1.0 : 0.16));
      s = layer < 0.5 ? aInfo.w * 0.65 * uGran : (layer < 1.5 ? aInfo.w * uGran : 2.2 + aInfo.w * 1.4 * uGran);
    }
    a = min(1.0, a * uDim * tw) * uEnergy;
    s *= uPx;
    float sig = max(0.42, s * 0.5);
    float e = s * 0.5 / sig; a *= min(1.0, e * e);
    vSig = sig; vSize = max(2.0, ceil(sig * 6.0)); gl_PointSize = vSize;
    vCol = col; vA = a;
    gl_Position = a > 0.0 ? vec4(aPos * uScale, 0.0, 1.0) : vec4(2.0, 2.0, 2.0, 1.0);
  }`;
var FS_PTS = `
  precision mediump float;
  varying vec3 vCol; varying float vA, vSize, vSig;
  void main() {
    vec2 d = (gl_PointCoord - 0.5) * vSize;
    float w = exp(-dot(d, d) / (2.0 * vSig * vSig));
    gl_FragColor = vec4(vCol * (vA * w), 1.0);
  }`;
var VS_FULL = `
  attribute vec2 aXY; varying vec2 vUv;
  void main() { vUv = aXY * 0.5 + 0.5; gl_Position = vec4(aXY, 0.0, 1.0); }`;
var FS_DOWN = `
  precision mediump float;
  uniform sampler2D uTex; uniform vec2 uTexel; varying vec2 vUv;
  void main() {
    gl_FragColor = 0.25 * (texture2D(uTex, vUv + uTexel * vec2(-1.0, -1.0)) + texture2D(uTex, vUv + uTexel * vec2(1.0, -1.0))
                         + texture2D(uTex, vUv + uTexel * vec2(-1.0, 1.0)) + texture2D(uTex, vUv + uTexel * vec2(1.0, 1.0)));
  }`;
var FS_BLUR = `
  precision mediump float;
  uniform sampler2D uTex; uniform vec2 uDir; varying vec2 vUv;
  void main() {
    vec2 o1 = uDir * 1.3846154, o2 = uDir * 3.2307692;
    gl_FragColor = texture2D(uTex, vUv) * 0.2270270
      + (texture2D(uTex, vUv + o1) + texture2D(uTex, vUv - o1)) * 0.3162162
      + (texture2D(uTex, vUv + o2) + texture2D(uTex, vUv - o2)) * 0.0702703;
  }`;
var FS_COMP = `
  #ifdef GL_FRAGMENT_PRECISION_HIGH
  precision highp float;
  #else
  precision mediump float;
  #endif
  uniform sampler2D uScene, uB1, uB2, uB3;
  uniform vec2 uRes; uniform float uSec, uGain, uExpo, uNeb; uniform vec3 uNebA, uNebB;
  varying vec2 vUv;
  float hash(vec2 p) { p = fract(p * vec2(123.34, 456.21)); p += dot(p, p + 45.32); return fract(p.x * p.y); }
  float noise(vec2 p) {
    vec2 i = floor(p), f = fract(p); f = f * f * (3.0 - 2.0 * f);
    return mix(mix(hash(i), hash(i + vec2(1.0, 0.0)), f.x), mix(hash(i + vec2(0.0, 1.0)), hash(i + vec2(1.0, 1.0)), f.x), f.y);
  }
  float fbm(vec2 p) { float v = 0.0, a = 0.5; for (int i = 0; i < 5; i++) { v += a * noise(p); p = p * 2.03 + 17.1; a *= 0.5; } return v; }
  void main() {
    vec3 scene = texture2D(uScene, vUv).rgb;
    vec3 bloom = texture2D(uB1, vUv).rgb * 0.8 + texture2D(uB2, vUv).rgb * 0.7 + texture2D(uB3, vUv).rgb * 0.6;
    vec3 c = 1.0 - exp(-(scene + bloom) * uGain * uExpo);
    vec2 q = (vUv - 0.5) * 2.0; float d = length(q) / 1.41421;
    vec3 bg = mix(vec3(0.078, 0.059, 0.118), vec3(0.027, 0.024, 0.043), clamp(d / 0.75, 0.0, 1.0));
    vec2 np = vec2(vUv.x * uRes.x / uRes.y, vUv.y) * 2.6;
    float n1 = fbm(np + vec2(uSec * 0.010, -uSec * 0.007)), n2 = fbm(np * 1.4 + vec2(-uSec * 0.008, 4.0));
    bg += (uNebA * smoothstep(0.42, 0.9, n1) + uNebB * smoothstep(0.48, 0.95, n2)) * uNeb * (1.0 - 0.7 * clamp(d, 0.0, 1.0));
    vec3 o = 1.0 - (1.0 - bg) * (1.0 - c);
    o += (hash(gl_FragCoord.xy) - 0.5) / 255.0;
    gl_FragColor = vec4(o, 1.0);
  }`;
function makeWebGL(canvas, dust, size, base = CYAN) {
  const attrs = { alpha: false, antialias: false, depth: false, stencil: false, premultipliedAlpha: false, preserveDrawingBuffer: false, powerPreference: "low-power" };
  let gl = canvas.getContext("webgl2", attrs);
  const gl2 = !!gl;
  if (!gl) gl = canvas.getContext("webgl", attrs);
  if (!gl) return null;
  let progs, bufPos, bufStat, bufTri, fmt2, targets = null, lost = false;
  function compile(vsSrc, fsSrc) {
    const sh = (type, src) => {
      const s = gl.createShader(type);
      gl.shaderSource(s, src);
      gl.compileShader(s);
      if (!gl.getShaderParameter(s, gl.COMPILE_STATUS) && !gl.isContextLost()) throw new Error(gl.getShaderInfoLog(s));
      return s;
    };
    const p = gl.createProgram();
    gl.attachShader(p, sh(gl.VERTEX_SHADER, vsSrc));
    gl.attachShader(p, sh(gl.FRAGMENT_SHADER, fsSrc));
    ["aPos", "aInfo", "aA"].forEach((n2, i) => gl.bindAttribLocation(p, i, n2));
    gl.bindAttribLocation(p, 0, "aXY");
    gl.linkProgram(p);
    if (!gl.getProgramParameter(p, gl.LINK_STATUS) && !gl.isContextLost()) throw new Error(gl.getProgramInfoLog(p));
    const u = {};
    const n = gl.getProgramParameter(p, gl.ACTIVE_UNIFORMS) || 0;
    for (let i = 0; i < n; i++) {
      const name = gl.getActiveUniform(p, i).name;
      u[name.replace("[0]", "")] = gl.getUniformLocation(p, name);
    }
    return { p, u };
  }
  function pickFormat() {
    if (gl2 && gl.getExtension("EXT_color_buffer_float")) return { internal: gl.RGBA16F, type: gl.HALF_FLOAT, hdr: true };
    return { internal: gl.RGBA, type: gl.UNSIGNED_BYTE, hdr: false };
  }
  function texture(w, h) {
    const t = gl.createTexture();
    gl.bindTexture(gl.TEXTURE_2D, t);
    gl.texImage2D(gl.TEXTURE_2D, 0, fmt2.internal, w, h, 0, gl.RGBA, fmt2.type, null);
    gl.texParameteri(gl.TEXTURE_2D, gl.TEXTURE_MIN_FILTER, gl.LINEAR);
    gl.texParameteri(gl.TEXTURE_2D, gl.TEXTURE_MAG_FILTER, gl.LINEAR);
    gl.texParameteri(gl.TEXTURE_2D, gl.TEXTURE_WRAP_S, gl.CLAMP_TO_EDGE);
    gl.texParameteri(gl.TEXTURE_2D, gl.TEXTURE_WRAP_T, gl.CLAMP_TO_EDGE);
    return t;
  }
  function target(w, h) {
    const tex = texture(w, h), fb = gl.createFramebuffer();
    gl.bindFramebuffer(gl.FRAMEBUFFER, fb);
    gl.framebufferTexture2D(gl.FRAMEBUFFER, gl.COLOR_ATTACHMENT0, gl.TEXTURE_2D, tex, 0);
    const ok = gl.checkFramebufferStatus(gl.FRAMEBUFFER) === gl.FRAMEBUFFER_COMPLETE;
    gl.bindFramebuffer(gl.FRAMEBUFFER, null);
    return { tex, fb, w, h, ok };
  }
  const allTargets = () => [targets.scene, ...targets.levels.flat()];
  function freeTargets() {
    if (!targets) return;
    allTargets().forEach((t) => {
      gl.deleteTexture(t.tex);
      gl.deleteFramebuffer(t.fb);
    });
    targets = null;
  }
  function ensureTargets() {
    const { W, H } = size;
    if (targets && targets.w === W && targets.h === H) return true;
    for (let attempt = 0; attempt < 2; attempt++) {
      freeTargets();
      const lv = (d) => [Math.max(1, Math.ceil(W / d)), Math.max(1, Math.ceil(H / d))];
      targets = { w: W, h: H, scene: target(W, H), levels: [2, 4, 8].map((d) => [target(...lv(d)), target(...lv(d))]) };
      if (allTargets().every((t) => t.ok)) return true;
      if (!fmt2.hdr) break;
      fmt2 = { internal: gl.RGBA, type: gl.UNSIGNED_BYTE, hdr: false };
    }
    return false;
  }
  function setup() {
    lost = false;
    targets = null;
    fmt2 = pickFormat();
    progs = { pts: compile(VS_PTS, FS_PTS), down: compile(VS_FULL, FS_DOWN), blur: compile(VS_FULL, FS_BLUR), comp: compile(VS_FULL, FS_COMP) };
    const buf = (data, usage) => {
      const b = gl.createBuffer();
      gl.bindBuffer(gl.ARRAY_BUFFER, b);
      gl.bufferData(gl.ARRAY_BUFFER, data, usage);
      return b;
    };
    bufPos = buf(dust.pos, gl.DYNAMIC_DRAW);
    bufStat = buf(dust.stat, gl.STATIC_DRAW);
    bufTri = buf(new Float32Array([-1, -1, 3, -1, -1, 3]), gl.STATIC_DRAW);
  }
  try {
    setup();
  } catch (err) {
    console.warn("unfold avatar: WebGL setup failed", err);
    return null;
  }
  const onLost = (e) => {
    e.preventDefault();
    lost = true;
  };
  const onRestored = () => {
    try {
      setup();
    } catch (err) {
      console.warn(err);
    }
  };
  canvas.addEventListener("webglcontextlost", onLost);
  canvas.addEventListener("webglcontextrestored", onRestored);
  function pass(prog, dst, src, name, v) {
    gl.bindFramebuffer(gl.FRAMEBUFFER, dst.fb);
    gl.viewport(0, 0, dst.w, dst.h);
    gl.useProgram(prog.p);
    gl.activeTexture(gl.TEXTURE0);
    gl.bindTexture(gl.TEXTURE_2D, src.tex);
    gl.uniform1i(prog.u.uTex, 0);
    gl.uniform2f(prog.u[name], v[0], v[1]);
    gl.drawArrays(gl.TRIANGLES, 0, 3);
  }
  const formedArr = new Float32Array(6), gainArr = new Float32Array(6);
  return {
    name: gl2 ? "WebGL2" : "WebGL1",
    draw(X, n, sec, still) {
      if (lost || gl.isContextLost() || !ensureTargets()) return;
      const { W, H, DPR } = size;
      const scale = Math.min(W / 300, H / 400) * 0.98, sx = scale * 2 / W, sy = -scale * 2 / H;
      const out = fmt2.hdr ? 1 : 0.3;
      const tint = X.tint === "grey" ? 1 : X.tint === "warm" ? 2 : 0;
      gl.bindFramebuffer(gl.FRAMEBUFFER, targets.scene.fb);
      gl.viewport(0, 0, W, H);
      gl.clearColor(0, 0, 0, 0);
      gl.clear(gl.COLOR_BUFFER_BIT);
      gl.enable(gl.BLEND);
      gl.blendFunc(gl.ONE, gl.ONE);
      const P = progs.pts;
      gl.useProgram(P.p);
      for (let g = 0; g < 6; g++) {
        formedArr[g] = dust.formed(g) ? 1 : 0;
        gainArr[g] = GAINS[g] * out;
      }
      gl.uniform1fv(P.u.uFormed, formedArr);
      gl.uniform1fv(P.u.uGain, gainArr);
      gl.uniform2f(P.u.uScale, sx, sy);
      const col = tint === 1 ? GREY : base;
      gl.uniform3f(P.u.uCol, col[0] / 255, col[1] / 255, col[2] / 255);
      gl.uniform1f(P.u.uTint, tint);
      gl.uniform1f(P.u.uDim, X.dim);
      gl.uniform1f(P.u.uStill, still ? 1 : 0);
      gl.uniform1f(P.u.uSec, sec % 3600);
      gl.uniform1f(P.u.uPx, DPR >= 1.5 ? 1.3 : 1);
      gl.uniform1f(P.u.uGran, granOf(n));
      gl.uniform1f(P.u.uEnergy, energyOf(n));
      gl.bindBuffer(gl.ARRAY_BUFFER, bufPos);
      gl.bufferSubData(gl.ARRAY_BUFFER, 0, dust.pos.subarray(0, n * 2));
      gl.enableVertexAttribArray(0);
      gl.vertexAttribPointer(0, 2, gl.FLOAT, false, 0, 0);
      gl.bindBuffer(gl.ARRAY_BUFFER, bufStat);
      gl.enableVertexAttribArray(1);
      gl.vertexAttribPointer(1, 4, gl.FLOAT, false, STAT * 4, 0);
      gl.enableVertexAttribArray(2);
      gl.vertexAttribPointer(2, 4, gl.FLOAT, false, STAT * 4, 16);
      if (n > 0) gl.drawArrays(gl.POINTS, 0, n);
      gl.disableVertexAttribArray(1);
      gl.disableVertexAttribArray(2);
      gl.disable(gl.BLEND);
      gl.bindBuffer(gl.ARRAY_BUFFER, bufTri);
      gl.vertexAttribPointer(0, 2, gl.FLOAT, false, 0, 0);
      let src = targets.scene;
      for (const [a, b] of targets.levels) {
        pass(progs.down, a, src, "uTexel", [1 / src.w, 1 / src.h]);
        pass(progs.blur, b, a, "uDir", [1 / a.w, 0]);
        pass(progs.blur, a, b, "uDir", [0, 1 / a.h]);
        src = a;
      }
      gl.bindFramebuffer(gl.FRAMEBUFFER, null);
      gl.viewport(0, 0, W, H);
      const C = progs.comp;
      gl.useProgram(C.p);
      [targets.scene, ...targets.levels.map((l) => l[0])].forEach((t, i) => {
        gl.activeTexture(gl.TEXTURE0 + i);
        gl.bindTexture(gl.TEXTURE_2D, t.tex);
      });
      gl.uniform1i(C.u.uScene, 0);
      gl.uniform1i(C.u.uB1, 1);
      gl.uniform1i(C.u.uB2, 2);
      gl.uniform1i(C.u.uB3, 3);
      gl.uniform2f(C.u.uRes, W, H);
      gl.uniform1f(C.u.uSec, still ? 0 : sec % 3600);
      gl.uniform1f(C.u.uGain, 1 / out);
      gl.uniform1f(C.u.uExpo, 1.25);
      const nA = tint === 1 ? GREY : tint === 2 ? WARM : base, nB = tint === 1 ? GREY : base.map((v) => v * 0.7);
      gl.uniform3f(C.u.uNebA, nA[0] / 255, nA[1] / 255, nA[2] / 255);
      gl.uniform3f(C.u.uNebB, nB[0] / 255, nB[1] / 255, nB[2] / 255);
      gl.uniform1f(C.u.uNeb, 0.075 * Math.min(1, X.dim));
      gl.drawArrays(gl.TRIANGLES, 0, 3);
      gl.activeTexture(gl.TEXTURE0);
    },
    dispose() {
      canvas.removeEventListener("webglcontextlost", onLost);
      canvas.removeEventListener("webglcontextrestored", onRestored);
      if (!gl.isContextLost()) {
        freeTargets();
        Object.values(progs).forEach((p) => gl.deleteProgram(p.p));
        [bufPos, bufStat, bufTri].forEach((b) => gl.deleteBuffer(b));
      }
    }
  };
}
var CAP_2D = 4e3;
function makeCanvas2D(canvas, dust, size, base = CYAN) {
  const ctx = canvas.getContext("2d");
  if (!ctx) return null;
  return {
    name: "Canvas 2D",
    draw(X, n0, sec, still) {
      const { W, H } = size;
      const n = Math.min(n0, CAP_2D);
      const scale = Math.min(W / 300, H / 400) * 0.98, cx = W / 2, cy = H / 2;
      ctx.globalCompositeOperation = "source-over";
      ctx.fillStyle = "#0a0812";
      ctx.fillRect(0, 0, W, H);
      ctx.globalCompositeOperation = "lighter";
      const st = dust.stat, pos = dust.pos;
      for (let i = 0; i < n; i++) {
        const k = i * STAT, g = st[k], formed = dust.formed(g), layer = st[k + 5];
        const col = X.tint === "grey" ? GREY : formed && X.tint === "warm" ? WARM : base;
        const tw = still ? 1 : 0.75 + Math.sin(sec * 3 + st[k + 2] * 3) * 0.25;
        const a = Math.min(1, st[k + 4] * X.dim * tw * (formed ? GAINS[g] : GAINS[5] * st[k + 6] * (layer === 0 ? 0.5 : layer === 1 ? 1 : 0.16)) * 2);
        if (a <= 4e-3) continue;
        ctx.fillStyle = `rgba(${col[0]},${col[1]},${col[2]},${a.toFixed(3)})`;
        const sz = Math.max(1, st[k + 3] * 1.6 * (formed ? 1.2 : layer === 2 ? 2 : 1));
        ctx.fillRect(cx + pos[2 * i] * scale - sz / 2, cy + pos[2 * i + 1] * scale - sz / 2, sz, sz);
      }
      ctx.globalCompositeOperation = "source-over";
    },
    dispose() {
    }
  };
}
var TIER_RGB = { cyan: [95, 243, 255], magenta: [255, 95, 210], violet: [169, 139, 255], amber: [255, 197, 110], rose: [255, 143, 168], mint: [127, 240, 192], "ice-blue": [184, 230, 255], coral: [255, 143, 106], lime: [200, 240, 110], "white-gold": [255, 233, 184] };
function dustRenderer(canvas, { reducedMotion = false, grains = 1e4, colour = "cyan" } = {}) {
  const base = TIER_RGB[colour] ?? CYAN;
  DEBUG.live += 1;
  DEBUG.created += 1;
  const dust = makeDust(grains);
  const size = { W: 1, H: 1, DPR: 1 };
  const measure = () => {
    const r = canvas.getBoundingClientRect();
    size.DPR = Math.min(2, globalThis.devicePixelRatio || 1);
    const w = Math.max(1, Math.round(r.width * size.DPR)), h = Math.max(1, Math.round(r.height * size.DPR));
    if (w === size.W && h === size.H) return false;
    size.W = w;
    size.H = h;
    canvas.width = w;
    canvas.height = h;
    return true;
  };
  measure();
  const gfx = makeWebGL(canvas, dust, size, base) ?? makeCanvas2D(canvas, dust, size, base);
  let scene = null;
  let reduced = reducedMotion;
  let visible = true;
  let disposed = false;
  let raf = 0;
  let timer = 0;
  let last = 0;
  let shown = 0;
  let frames = 0;
  let bye = null;
  const resize = () => {
    if (measure()) paintStill();
  };
  const ro = typeof ResizeObserver === "function" ? new ResizeObserver(resize) : null;
  if (ro) {
    ro.observe(canvas);
    DEBUG.observers += 1;
  }
  const moving = () => (FPS[scene?.motion] ?? FPS.calm) > 0;
  const want = () => !disposed && visible && !reduced && scene && gfx && moving();
  const target = () => Math.round(grains * (scene?.density ?? 1));
  function frame(ts, still) {
    const sec = ts / 1e3;
    const dt = last ? Math.min(0.05, (ts - last) / 1e3) : 0.016;
    last = ts;
    const goal = target();
    shown = still ? goal : Math.round(shown + (goal - shown) * Math.min(1, dt * 3));
    if (Math.abs(goal - shown) < 50) shown = goal;
    const amp = scene.face === "speak" && !still ? 0.35 + 0.65 * Math.abs(Math.sin(sec * 7.3) * Math.sin(sec * 3.1 + 1)) : 0.5;
    const X = expressionOf(scene, still ? 0 : sec, amp);
    if (bye) {
      const k = clamp((ts - bye.t0) / bye.ms, 0, 1);
      X.eyes = X.mouth = X.sym = null;
      X.cloud = "disperse";
      X.dim *= (1 - k) * (1 - k);
    }
    dust.step(X, Math.max(shown, goal), still ? 0 : sec, dt, still);
    gfx.draw(X, shown, sec, still);
    frames += 1;
    DEBUG.frames += 1;
  }
  function paintStill() {
    if (!disposed && visible && scene && gfx) frame(performance.now(), true);
  }
  function cancel() {
    if (raf) {
      cancelAnimationFrame(raf);
      raf = 0;
      DEBUG.rafs -= 1;
    }
    if (timer) {
      clearTimeout(timer);
      timer = 0;
      DEBUG.timeouts -= 1;
    }
  }
  function tick(ts) {
    raf = 0;
    DEBUG.rafs -= 1;
    if (!want()) return;
    const fps = FPS[scene.motion] ?? FPS.calm;
    if (fps >= 30 && last && ts - last < 1e3 / fps - 2) return schedule();
    frame(ts, false);
    schedule();
  }
  function schedule() {
    if (!want() || raf || timer) return;
    const fps = FPS[scene.motion] ?? FPS.calm;
    if (fps >= 30) {
      raf = requestAnimationFrame(tick);
      DEBUG.rafs += 1;
      return;
    }
    timer = setTimeout(() => {
      timer = 0;
      DEBUG.timeouts -= 1;
      if (!want()) return;
      raf = requestAnimationFrame(tick);
      DEBUG.rafs += 1;
    }, Math.round(1e3 / fps));
    DEBUG.timeouts += 1;
  }
  return {
    name: gfx?.name ?? "none",
    draw(next) {
      const changed = !scene || next.key !== scene.key;
      scene = next;
      canvas.dataset.scene = next.key;
      if (bye) return;
      if (reduced || !moving()) {
        cancel();
        if (changed) paintStill();
        return;
      }
      if (changed) {
        cancel();
        last = 0;
      }
      schedule();
    },
    setReducedMotion(on) {
      reduced = Boolean(on);
      if (bye) return;
      cancel();
      if (reduced || !moving()) paintStill();
      else schedule();
    },
    /** The tab or window is hidden (or the canvas is off screen): stop rendering until it shows. */
    setVisible(on) {
      visible = Boolean(on);
      if (bye) return;
      if (!visible) {
        cancel();
        return;
      }
      last = 0;
      if (reduced || !moving()) paintStill();
      else schedule();
    },
    /** The app's quit: the face lets go and the dust disperses and fades out over `ms` (a fade under
     *  reduced motion). True when it started. Not gated on `visible`: a stale flag would silently
     *  skip the goodbye, and a page that is really hidden runs no animation frame anyway. */
    goodbye(ms = 500) {
      if (disposed || !gfx || !scene) return false;
      if (bye) return true;
      cancel();
      bye = { t0: performance.now(), ms };
      canvas.dataset.goodbye = "dissolving";
      if (reduced) {
        canvas.style.transition = `opacity ${ms}ms ease-in`;
        canvas.style.opacity = "0";
        return true;
      }
      last = 0;
      const step = (ts) => {
        raf = 0;
        DEBUG.rafs -= 1;
        if (disposed) return;
        frame(ts, false);
        if (ts - bye.t0 < ms) {
          raf = requestAnimationFrame(step);
          DEBUG.rafs += 1;
        } else canvas.dataset.goodbye = "done";
      };
      raf = requestAnimationFrame(step);
      DEBUG.rafs += 1;
      return true;
    },
    stats: () => ({ renderer: gfx?.name ?? "none", grains, shown, frames, running: Boolean(raf || timer), fps: scene && want() ? FPS[scene.motion] : 0 }),
    dispose() {
      if (disposed) return;
      disposed = true;
      cancel();
      if (ro) {
        ro.disconnect();
        DEBUG.observers -= 1;
      }
      gfx?.dispose();
      DEBUG.live -= 1;
    }
  };
}

// src/client/trajectory-view.jsx
var import_react2 = require("react");

// src/redact.js
var REDACTED = "[redacted]";
var INVISIBLE_GATE = /[\0-\x08\x0e-\x1f\x7f\p{Cf}\u2065]|\\u/u;
var INVISIBLE = /[\0-\x08\x0e-\x1f\x7f\p{Cf}\u2065]|\\{1,2}u(?:00(?:0[0-8EFef]|1[0-9A-Fa-f])|007[Ff]|00[Aa][Dd]|061[Cc]|180[Ee]|200[B-Fb-f]|202[A-Ea-e]|206[0-9A-Fa-f]|[Ff][Ee][Ff][Ff])/gu;
var INVISIBLE_NAME = /(?<![A-Za-z0-9_-]|[\0-\x08\x0e-\x1f\x7f\p{Cf}\u2065]|\\{1,2}u(?:00(?:0[0-8EFef]|1[0-9A-Fa-f])|007[Ff]|00[Aa][Dd]|061[Cc]|180[Ee]|200[B-Fb-f]|202[A-Ea-e]|206[0-9A-Fa-f]|[Ff][Ee][Ff][Ff]))(?:(?<!\\)|(?=[nrt]))((?:[A-Za-z0-9_-]|[\0-\x08\x0e-\x1f\x7f\p{Cf}\u2065]|\\{1,2}u(?:00(?:0[0-8EFef]|1[0-9A-Fa-f])|007[Ff]|00[Aa][Dd]|061[Cc]|180[Ee]|200[B-Fb-f]|202[A-Ea-e]|206[0-9A-Fa-f]|[Ff][Ee][Ff][Ff]))+)((?:\\?["'])?[ \t]*[:=][ \t]*)((?:[\0-\x08\x0e-\x1f\x7f\p{Cf}\u2065]|\\{1,2}u(?:00(?:0[0-8EFef]|1[0-9A-Fa-f])|007[Ff]|00[Aa][Dd]|061[Cc]|180[Ee]|200[B-Fb-f]|202[A-Ea-e]|206[0-9A-Fa-f]|[Ff][Ee][Ff][Ff]))*)/gu;
var NAME_STEM = /pass|secret|token|key|authorization/i;
var INVISIBLE_EXPLICIT = /(^|\r\n|\r(?!\n)|\n)([ \t]*(?:-[ \t]+)*\?[ \t][^\r\n#]*?["']?)((?:[A-Za-z0-9_:-]|[\0-\x08\x0e-\x1f\x7f\p{Cf}\u2065]|\\{1,2}u(?:00(?:0[0-8EFef]|1[0-9A-Fa-f])|007[Ff]|00[Aa][Dd]|061[Cc]|180[Ee]|200[B-Fb-f]|202[A-Ea-e]|206[0-9A-Fa-f]|[Ff][Ee][Ff][Ff]))+)(["']?[ \t]*(?:#[^\r\n]*)?(?=\r\n|\r(?!\n)|\n|$)|["']?[ \t]*:[^\r\n]*)/gu;
function nameText(s) {
  if (!INVISIBLE_GATE.test(s)) return s;
  return s.replace(INVISIBLE_NAME, (m, run, sep, after) => {
    const name = run.replace(INVISIBLE, "");
    return (name !== run || after) && NAME_STEM.test(name) ? `${name}${sep}` : m;
  }).replace(INVISIBLE_EXPLICIT, (m, nl, head, run, tail) => {
    const name = run.replace(INVISIBLE, "");
    return name !== run && NAME_STEM.test(name) ? `${nl}${head}${name}${tail}` : m;
  });
}
var OPEN_END = false;
function laterLine(m, nl, indent, before, name, sep, props, tail, run, br, indicator, body, prefix, q, close, offset, string) {
  const head = `${nl}${indent}${before}${name}${sep}`;
  if (indicator !== void 0) return `${head}${props}${tail}${run}${br}${indicator}${/\S/.test(body) ? `${/^\r?\n|^\r/.exec(body)[0]}${/[\r\n]([ \t]*)\S/.exec(body)[1]}${REDACTED}` : body}`;
  if (prefix !== void 0) {
    if (OPEN_END && q === void 0 && !/[\r\n]/.test(string.slice(offset + m.length))) return `${head}${props}${tail}${run}${br}${prefix}`;
    return `${head}${props}${tail}${run}${br}${prefix}${q ? `${q}${REDACTED}${close}` : REDACTED}`;
  }
  return `${head}${props.replace(/^([ \t]+)[\s\S]+$/, `$1${REDACTED}`)}${tail}${run}`;
}
var CONTEXT_FREE_TEXT = [
  [/\b([A-Z0-9_]+)=(?<=(?:TOKEN|SECRET|PASSWORD|API_KEY|APIKEY)[A-Z0-9_]*=)("(?:[^"\\]|\\[\s\S]|\\$)*(?:"|$)|'(?:[^'\\]|\\[\s\S]|\\$)*(?:'|$)|`(?:[^`\\]|\\[\s\S]|\\$)*(?:`|$)|\S+)/g, (_, name) => `${name}=${REDACTED}`, /=/],
  [/\b(Bearer|Basic)\s+[A-Za-z0-9._~+/=-]+/g, (_, scheme) => `${scheme} ${REDACTED}`],
  [/\b(bearer|basic)\s+(?=[A-Za-z0-9._~+/=-]*[0-9])[A-Za-z0-9._~+/=-]{16,}/gi, (_, scheme) => `${scheme} ${REDACTED}`],
  [/\bAIza[0-9A-Za-z_-]{20,}/g, () => REDACTED],
  [/(?:(?<![A-Za-z0-9_-])|(?<=\\[nrt]))sk-(?=[A-Za-z0-9_-]*[A-Z])(?=[A-Za-z0-9_-]*[a-z])(?=[A-Za-z0-9_-]*[0-9])[A-Za-z0-9_-]{20,}/g, () => REDACTED]
];
var SECRET_TEXT = [
  // Whole-value priority: a credential key's value is secret as ONE unit, whatever it
  // starts with ("Bearer ", "Basic ", even an already-redacted marker, which is untrusted input),
  // so the key rules run first and no inner pattern can split a value they recognise.
  // A quoted value runs to its UNESCAPED closing quote (JSON: `\"` and `\\` do not end it; a
  // trailing lone `\` is an escape still to come), or to the end while it is still open (a
  // streamed `KEY="…` is hidden until its quote arrives). The `=` is found first and the name
  // looked for behind it, so a long word of names is one pass, with or without a value after it.
  CONTEXT_FREE_TEXT[0],
  // A block indicator with an anchor or tag before it (`password: &a |`, `!!str >-`,
  // `!<tag:yaml.org,2002:str> |`, one or two of them, each followed by a space or tab) hides
  // that property with the block: it serves as `password: |` and its block, the shape of the
  // plain form. The plain indicator, and every key line the scan below reads more broadly
  // (quoted keys, invisible characters, explicit keys past blanks), is left to `[redactYamlBlocks]`.
  // YAML allows at most one anchor and one tag on a node, so a line with three or more is
  // invalid and no rule here or below matches it: it is left as written and nothing on it is
  // remembered (#396).
  [/(^|\n)(?=[^\n]*:[ \t]*(?:[&!][^\s"'`]*[ \t]+){1,2}[>|][-+0-9]*(?:[ \t]*#[^\r\n]*)?[ \t]*\r?(?:\n|$))(?=([ \t]*))\2([^\n]*?(?=[A-Za-z0-9])(?:(?<![A-Za-z0-9_-])|(?<=(?<![A-Za-z0-9_-])-{1,2})|(?<=\\[nrt])))((?:[A-Za-z0-9]+[_-])*(?:passphrase|passw(?:or)?d|pass|secret(?:[_-](?:access[_-])?key)?|token|api[_-]?key|private[_-]?key|authorization))([ \t]*:[ \t]*)(?:[&!][^\s"'`]*[ \t]+){1,2}([>|][-+0-9]*(?:[ \t]*#[^\r\n]*)?[ \t]*\r?)(?=\n|$)((?:\n(?:\2[ \t]+[^\n]*|[ \t]*\r?(?=\n|$)))*)/gi, (_, nl, indent, before, name, sep, indicator, block) => `${nl}${indent}${before}${name}${sep}${indicator}${/\S/.test(block) ? `
${indent}  ${REDACTED}${block.endsWith("\r") ? "\r" : ""}` : block}`, /:[ \t]*[&!>|]/],
  [/(^|\n)(?=[^\n]*:[ \t]*(?:[&!][^\s"'`]*[ \t]+){1,2}[>|][-+0-9]*(?:[ \t]*#[^\r\n]*)?[ \t]*\r?(?:\n|$))(?=([ \t]*))\2([^\n]*?(?=[A-Za-z0-9])(?:(?<![A-Za-z0-9_-])|(?<=(?<![A-Za-z0-9_-])-{1,2})|(?<=\\[nrt])))((?:[A-Za-z][a-z0-9]*(?![a-z0-9])(?:[A-Z][a-z0-9]*(?![a-z0-9]))*?(?:Token|Secret(?:(?:Access)?Key)?|Passw(?:or)?d|Passphrase|Pass|ApiKey|PrivateKey|Authorization)|(?:api|private)Key))([ \t]*:[ \t]*)(?:[&!][^\s"'`]*[ \t]+){1,2}([>|][-+0-9]*(?:[ \t]*#[^\r\n]*)?[ \t]*\r?)(?=\n|$)((?:\n(?:\2[ \t]+[^\n]*|[ \t]*\r?(?=\n|$)))*)/g, (_, nl, indent, before, name, sep, indicator, block) => `${nl}${indent}${before}${name}${sep}${indicator}${/\S/.test(block) ? `
${indent}  ${REDACTED}${block.endsWith("\r") ? "\r" : ""}` : block}`, /:[ \t]*[&!>|]/],
  // A YAML block scalar under a name (`password: |` or `>`, then the lines under it) is hidden
  // whole, its key line kept, text before the name on that line too: YAML_KEY finds its key line
  // and yamlBlockEnd where the block ends. It runs before the name rules, so they leave its `|`
  // or `>` alone.
  [redactYamlBlocks, null, /:[\x00-\x09\x0B\x0C\x0E-\x20\x7F-\xA0\xAD\u061C\u1680\u180E\u2000-\u200F\u2028-\u202F\u205F-\u2064\u3000\uFEFF]*[&!>|]/],
  [redactExplicitKeyValues, null, /\\|(?:^|[\r\n])[ \t]*(?:-[ \t]+)*\?[ \t]/],
  // A credential key line that ends at its colon, or at up to two anchors and tags (`&a`, `!!str`),
  // a comment after them or not, continues on a later line (#396, #410). Blank lines and comment lines
  // are skipped, and so are lines of anchors and tags alone indented under the key. Then the first
  // line strictly more indented than the key line is its value, hidden with the plain lines that
  // continue it (a quoted one up to its closing quote), or a block indicator (`|`, `>-`), whose
  // lines are hidden. A more indented mapping line (a name and a colon, quoted or not) is a child
  // key, never the value: it is left to the name rules, which hide only a credential child's value.
  // A line at the key's indent or less is a sibling: nothing is hidden or remembered from it, and an
  // anchor or tag with no value on the key line is hidden, as at the end of the text. A comment is
  // never a value, a comment line that names a credential starts nothing, and the key line and each
  // blank, comment, anchor and tag line stay as written. A line ends at \n, \r\n or a lone \r. Each
  // line is read forward from its start, its indent taken whole (a lookahead and its backreference),
  // so a key line costs one pass over it and the lines under it. An explicit key (#406), a `? name`
  // line (a list item's `- ? name` too, a trailing comment after the name, a quoted name taken
  // whole with any colon in it) then, past any blank or comment lines, a `:` line at its indent
  // with nothing after the colon but blanks, anchors, tags or a comment, is a key line too: its
  // `:` line ends it, and the lines under it are read from there. A `? name` line followed by a
  // `:` line with a block indicator (`: |`, `: >-`, anchors and tags too) is the previous rules'
  // block form.
  [/(^|(?:\r?\n|\r(?!\n)))(?=[^\r\n]*:(?:[ \t]+[&!][^\s"'`]*){0,2}(?:[ \t]+#[^\r\n]*)?[ \t]*(?:[\r\n]|$)|[ \t]*(?:-[ \t]+)?\?[ \t][^\r\n]*(?:(?:\r?\n|\r(?!\n))[ \t]*(?:#[^\r\n]*)?)*(?:\r?\n|\r(?!\n))[ \t]*:(?:[ \t]+[&!][^\s"'`]*){0,2}(?:[ \t]+#[^\r\n]*)?[ \t]*(?:[\r\n]|$))(?=([ \t]*))\2([^\r\n#]*?(?=[A-Za-z0-9"'])(?:(?<![A-Za-z0-9_-])|(?<=(?<![A-Za-z0-9_-])-{1,2})|(?<=\\[nrt])))((?:(?<!\\)"(?=[^"\r\n]*?(?<![A-Za-z0-9_-])(?:[A-Za-z0-9]+[_-])*(?:passphrase|passw(?:or)?d|pass|secret(?:[_-](?:access[_-])?key)?|token|api[_-]?key|private[_-]?key|authorization)(?![A-Za-z0-9_-]))[^"\r\n]*"|(?<!\\)'(?=[^'\r\n]*?(?<![A-Za-z0-9_-])(?:[A-Za-z0-9]+[_-])*(?:passphrase|passw(?:or)?d|pass|secret(?:[_-](?:access[_-])?key)?|token|api[_-]?key|private[_-]?key|authorization)(?![A-Za-z0-9_-]))[^'\r\n]*')|(?:[A-Za-z0-9]+[_-])*(?:passphrase|passw(?:or)?d|pass|secret(?:[_-](?:access[_-])?key)?|token|api[_-]?key|private[_-]?key|authorization))(["']?[ \t]*:|["']?[ \t]*(?:#[^\r\n]*)?(?=[\r\n])(?<=(?:^|[\r\n])[ \t]*(?:-[ \t]+)?\?[ \t][^\r\n]*)(?:(?:\r?\n|\r(?!\n))[ \t]*(?:#[^\r\n]*)?)*(?:\r?\n|\r(?!\n))\2[ \t]*:)((?:[ \t]+[&!][^\s"'`]*){0,2})((?:[ \t]+#[^\r\n]*)?[ \t]*)((?:(?:\r?\n|\r(?!\n))(?:[ \t]*(?:#[^\r\n]*)?|\2[ \t]+[&!][^\s"'`]*(?:[ \t]+[&!][^\s"'`]*)?(?:[ \t]+#[^\r\n]*)?[ \t]*)(?=[\r\n]|$))*)(?:((?:\r?\n|\r(?!\n)))(?:(\2[ \t]+(?:[&!][^\s"'`]*[ \t]+){0,2}[>|][-+0-9]*(?:[ \t]*#[^\r\n]*)?[ \t]*)(?=[\r\n]|$)((?:(?:\r?\n|\r(?!\n))(?:\2[ \t]+[^\r\n]*|[ \t]*(?=[\r\n]|$)))*)|(\2[ \t]+(?:[&!][^\s"'`]*[ \t]+){0,2}(?![ \t&!#\r\n]|[>|][-+0-9]*(?:[ \t]*#[^\r\n]*)?[ \t]*(?=[\r\n]|$)|(?:"[^"\r\n]*"|'[^'\r\n]*'|(?:[^\r\n: \t]|[ \t]+(?=[^\r\n: \t#]))+)[ \t]*:(?:[ \t]|(?=[\r\n]|$)))(?:(?:Bearer|Basic)[ \t]+(?=[A-Za-z0-9._~+/=-]))?)(?:(["'`])(?:(?!\13)[^\\]|\\[\s\S]|\\$)*(\13|$)|(?:[^ \t\r\n]|[ \t]+(?![ \t#\r\n]|$))+(?:(?:(?:\r?\n|\r(?!\n))[ \t]*(?=[\r\n]))*(?:\r?\n|\r(?!\n))\2[ \t]+(?![ \t#\r\n])[^\r\n]*)*))|(?=(?:\r?\n|\r(?!\n))(?!\2[ \t])[ \t]*[^\s#]|$))/gi, laterLine, /:[ \t]*(?:[&!#][^\r\n]*)?(?:[\r\n]|$)/],
  [/(^|(?:\r?\n|\r(?!\n)))(?=[^\r\n]*:(?:[ \t]+[&!][^\s"'`]*){0,2}(?:[ \t]+#[^\r\n]*)?[ \t]*(?:[\r\n]|$)|[ \t]*(?:-[ \t]+)?\?[ \t][^\r\n]*(?:(?:\r?\n|\r(?!\n))[ \t]*(?:#[^\r\n]*)?)*(?:\r?\n|\r(?!\n))[ \t]*:(?:[ \t]+[&!][^\s"'`]*){0,2}(?:[ \t]+#[^\r\n]*)?[ \t]*(?:[\r\n]|$))(?=([ \t]*))\2([^\r\n#]*?(?=[A-Za-z0-9"'])(?:(?<![A-Za-z0-9_-])|(?<=(?<![A-Za-z0-9_-])-{1,2})|(?<=\\[nrt])))((?:(?<!\\)"(?=[^"\r\n]*?(?<![A-Za-z0-9_-])(?:[A-Za-z][a-z0-9]*(?![a-z0-9])(?:[A-Z][a-z0-9]*(?![a-z0-9]))*?(?:Token|Secret(?:(?:Access)?Key)?|Passw(?:or)?d|Passphrase|Pass|ApiKey|PrivateKey|Authorization)|(?:api|private)Key)(?![A-Za-z0-9_-]))[^"\r\n]*"|(?<!\\)'(?=[^'\r\n]*?(?<![A-Za-z0-9_-])(?:[A-Za-z][a-z0-9]*(?![a-z0-9])(?:[A-Z][a-z0-9]*(?![a-z0-9]))*?(?:Token|Secret(?:(?:Access)?Key)?|Passw(?:or)?d|Passphrase|Pass|ApiKey|PrivateKey|Authorization)|(?:api|private)Key)(?![A-Za-z0-9_-]))[^'\r\n]*')|(?:[A-Za-z][a-z0-9]*(?![a-z0-9])(?:[A-Z][a-z0-9]*(?![a-z0-9]))*?(?:Token|Secret(?:(?:Access)?Key)?|Passw(?:or)?d|Passphrase|Pass|ApiKey|PrivateKey|Authorization)|(?:api|private)Key))(["']?[ \t]*:|["']?[ \t]*(?:#[^\r\n]*)?(?=[\r\n])(?<=(?:^|[\r\n])[ \t]*(?:-[ \t]+)?\?[ \t][^\r\n]*)(?:(?:\r?\n|\r(?!\n))[ \t]*(?:#[^\r\n]*)?)*(?:\r?\n|\r(?!\n))\2[ \t]*:)((?:[ \t]+[&!][^\s"'`]*){0,2})((?:[ \t]+#[^\r\n]*)?[ \t]*)((?:(?:\r?\n|\r(?!\n))(?:[ \t]*(?:#[^\r\n]*)?|\2[ \t]+[&!][^\s"'`]*(?:[ \t]+[&!][^\s"'`]*)?(?:[ \t]+#[^\r\n]*)?[ \t]*)(?=[\r\n]|$))*)(?:((?:\r?\n|\r(?!\n)))(?:(\2[ \t]+(?:[&!][^\s"'`]*[ \t]+){0,2}[>|][-+0-9]*(?:[ \t]*#[^\r\n]*)?[ \t]*)(?=[\r\n]|$)((?:(?:\r?\n|\r(?!\n))(?:\2[ \t]+[^\r\n]*|[ \t]*(?=[\r\n]|$)))*)|(\2[ \t]+(?:[&!][^\s"'`]*[ \t]+){0,2}(?![ \t&!#\r\n]|[>|][-+0-9]*(?:[ \t]*#[^\r\n]*)?[ \t]*(?=[\r\n]|$)|(?:"[^"\r\n]*"|'[^'\r\n]*'|(?:[^\r\n: \t]|[ \t]+(?=[^\r\n: \t#]))+)[ \t]*:(?:[ \t]|(?=[\r\n]|$)))(?:(?:Bearer|bearer|BEARER|Basic|basic|BASIC)[ \t]+(?=[A-Za-z0-9._~+/=-]))?)(?:(["'`])(?:(?!\13)[^\\]|\\[\s\S]|\\$)*(\13|$)|(?:[^ \t\r\n]|[ \t]+(?![ \t#\r\n]|$))+(?:(?:(?:\r?\n|\r(?!\n))[ \t]*(?=[\r\n]))*(?:\r?\n|\r(?!\n))\2[ \t]+(?![ \t#\r\n])[^\r\n]*)*))|(?=(?:\r?\n|\r(?!\n))(?!\2[ \t])[ \t]*[^\s#]|$))/g, laterLine, /:[ \t]*(?:[&!#][^\r\n]*)?(?:[\r\n]|$)/],
  // `name: value` / `name=value`, in JSON too. A quoted value ("…", '…' or `…`; spaces and escapes
  // included) runs to its unescaped closing quote, or to the end while open. After a name, an
  // authorization scheme in any case (`authorization: bearer x`) keeps its word and hides what
  // follows; a scheme with no name is the case-sensitive rule below, so "basic steps" stays prose.
  // A name is passphrase, password, passwd, pass, secret, secret key, secret access key, token, api
  // key, private key or authorization, in any case, as a whole token with any prefix joined by _ or
  // - (db_password, x-api-key, aws_secret_access_key), also right after a - or -- (--api-key=x):
  // `bypass` and `tokenizer` are words, not names.
  // After a name and its colon, up to two YAML anchors and tags (`&a`, `!!str`, `!secret`, in either
  // order, each followed by a space or tab, on the colon's line) come before the value: they are
  // hidden with it, so `password: &a x` serves as `password: [redacted]`, the shape of the plain
  // scalar. The skip never crosses a line break, so `password: &a` then `username: bob` hides only
  // `&a` and the next line's key is never read, or remembered, as the value. Anchors and tags
  // then a block indicator (and a comment) at the end of the line are a block scalar's key line
  // (the rules above), never a value, so neither an anchor nor a tag is read as one. YAML allows
  // at most one anchor and one tag on a node: a line with three or more before its value or its
  // indicator is invalid YAML, and these rules do not match it, so it is left as written, no anchor
  // or tag is hidden as its value and nothing on it is remembered; the block rules do not read it
  // either.
  // A key line that ends at its colon, or at its anchors and tags, or at a comment, is the later-line
  // rule's above, never these rules': here a name with no value on its line reads no later line, and
  // a comment is not a value. A quoted name with nothing after its colon (`"password":`) still reads
  // the next line, as JSON may break there. A quoted name is taken whole, a colon inside it
  // included. An explicit key's `? name` line whose value sits on its `:` line, past a trailing
  // comment or a gap, is the gap rules below: they run after these, so a comment's own text is read
  // by these rules first (#500).
  // An explicit key's name is one token to these rules and to the gap rules below: the first token
  // of a `? name` line (a list item's too, anchors and tags allowed before it) is taken whole,
  // quoted or not, so a colon in the name is never read as a name and a value and no part of the
  // name is remembered (#509). A quoted name is recognised while its quote closes on its line; an
  // unquoted one is the token right after `? `, and its colon has no blank after it (with one it is
  // the name's value on its own line). The guard sits at the name/separator boundary: it reads the
  // line's end, any gap, and the `:` line, so a `? name` line with no `:` line of its own is left
  // to these rules as before. Its bound is 240 characters of name and tail; past it, or with a
  // quote left open on its line, the line is read as text here and the value on the `:` line is
  // hidden by the gap rules' opaque-name branch -- over-redaction (a name's tail with it), never
  // service. A trailing comment is still read by these rules (#500).
  [/(?=[A-Za-z0-9"'])(?:(?<![A-Za-z0-9_-])|(?<=(?<![A-Za-z0-9_-])-{1,2})|(?<=\\[nrt]))((?:(?<!\\)"(?=[^"\r\n]*?(?<![A-Za-z0-9_-])(?:[A-Za-z0-9]+[_-])*(?:passphrase|passw(?:or)?d|pass|secret(?:[_-](?:access[_-])?key)?|token|api[_-]?key|private[_-]?key|authorization)(?![A-Za-z0-9_-]))[^"\r\n]*"|(?<!\\)'(?=[^'\r\n]*?(?<![A-Za-z0-9_-])(?:[A-Za-z0-9]+[_-])*(?:passphrase|passw(?:or)?d|pass|secret(?:[_-](?:access[_-])?key)?|token|api[_-]?key|private[_-]?key|authorization)(?![A-Za-z0-9_-]))[^'\r\n]*')|(?:[A-Za-z0-9]+[_-])*(?:passphrase|passw(?:or)?d|pass|secret(?:[_-](?:access[_-])?key)?|token|api[_-]?key|private[_-]?key|authorization))(?!(?<=(?:^|[\r\n])[ \t]{0,160}(?:-[ \t]+)?\?[ \t](?:[&!][^\s"'`]{0,80}[ \t]{1,40}){0,2}[ \t]{0,40}"[^"\r\n]{0,240})(?=[^"\r\n]{0,240}"|(?![^"\r\n]*:[ \t])[^"\r\n]*[\r\n]))(?!(?<=(?:^|[\r\n])[ \t]{0,160}(?:-[ \t]+)?\?[ \t](?:[&!][^\s"'`]{0,80}[ \t]{1,40}){0,2}[ \t]{0,40}'[^'\r\n]{0,240})(?=[^'\r\n]{0,240}'|(?![^'\r\n]*:[ \t])[^'\r\n]*[\r\n]))(?!(?=:(?![ \t\r\n])(?:(?!:[ \t])[^ \t"'#\r\n]){0,240}[ \t]*(?:#[^\r\n]*)?(?=[\r\n])(?:\r?\n|\r(?!\n))(?:[ \t]*(?:#[^\r\n]*)?(?:\r?\n|\r(?!\n)))*[ \t]*:)(?<=(?:^|[\r\n])[ \t]{0,160}(?:-[ \t]+)?\?[ \t](?:[&!][^\s"'`]{0,80}[ \t]{1,40}){0,2}[A-Za-z0-9_-]{1,240}))((?:["']?\s*=|\s*:(?!(?:[ \t]+[&!][^\s"'`]*){0,2}(?:[ \t]+#[^\r\n]*)?[ \t]*(?:[\r\n]|$))|["']\s*:(?!(?=[ \t]+[&!#])(?:[ \t]+[&!][^\s"'`]*){0,2}(?:[ \t]+#[^\r\n]*)?[ \t]*(?:[\r\n]|$)))\s*)(?!(?:[&!][^\s"'`]*[ \t]+){3})(?!(?:[&!][^\s"'`]*[ \t]+)*[>|][-+0-9]*(?:[ \t]*#[^\r\n]*)?[ \t]*(?:[\r\n]|$))(?:(?<=:[ \t]*)(?:[&!][^\s"'`]*[ \t]+){1,2})?(?:(["'`])(?:(?!\3)[^\\]|\\[\s\S]|\\$)*(\3|$)|(Bearer|Basic)\s+[A-Za-z0-9._~+/=-]+|(?![>|][-+0-9]*(?:[ \t]*#[^\r\n]*)?[ \t]*(?:[\r\n]|$))(?!Bearer\b|Basic\b|\[redacted\])[^\s"',}]+)/gi, (_, name, sep, q, close, scheme) => q ? `${name}${sep}${q}${REDACTED}${close}` : scheme ? `${name}${sep}${scheme} ${REDACTED}` : `${name}${sep}${REDACTED}`, /[:=]/],
  // The same names in camelCase or PascalCase (accessToken, ClientSecret, dbPassword, DbPass,
  // apiKey, authToken), case sensitive and whole-token, so accessLevel, MaxTokens, passRate and
  // PassengerCount stay words.
  // A name is a key only with its value, so a firstPass in prose stays a word.
  [/(?=[A-Za-z0-9"'])(?:(?<![A-Za-z0-9_-])|(?<=(?<![A-Za-z0-9_-])-{1,2})|(?<=\\[nrt]))((?:(?<!\\)"(?=[^"\r\n]*?(?<![A-Za-z0-9_-])(?:[A-Za-z][a-z0-9]*(?![a-z0-9])(?:[A-Z][a-z0-9]*(?![a-z0-9]))*?(?:Token|Secret(?:(?:Access)?Key)?|Passw(?:or)?d|Passphrase|Pass|ApiKey|PrivateKey|Authorization)|(?:api|private)Key)(?![A-Za-z0-9_-]))[^"\r\n]*"|(?<!\\)'(?=[^'\r\n]*?(?<![A-Za-z0-9_-])(?:[A-Za-z][a-z0-9]*(?![a-z0-9])(?:[A-Z][a-z0-9]*(?![a-z0-9]))*?(?:Token|Secret(?:(?:Access)?Key)?|Passw(?:or)?d|Passphrase|Pass|ApiKey|PrivateKey|Authorization)|(?:api|private)Key)(?![A-Za-z0-9_-]))[^'\r\n]*')|(?:[A-Za-z][a-z0-9]*(?![a-z0-9])(?:[A-Z][a-z0-9]*(?![a-z0-9]))*?(?:Token|Secret(?:(?:Access)?Key)?|Passw(?:or)?d|Passphrase|Pass|ApiKey|PrivateKey|Authorization)|(?:api|private)Key))(?!(?<=(?:^|[\r\n])[ \t]{0,160}(?:-[ \t]+)?\?[ \t](?:[&!][^\s"'`]{0,80}[ \t]{1,40}){0,2}[ \t]{0,40}"[^"\r\n]{0,240})(?=[^"\r\n]{0,240}"|(?![^"\r\n]*:[ \t])[^"\r\n]*[\r\n]))(?!(?<=(?:^|[\r\n])[ \t]{0,160}(?:-[ \t]+)?\?[ \t](?:[&!][^\s"'`]{0,80}[ \t]{1,40}){0,2}[ \t]{0,40}'[^'\r\n]{0,240})(?=[^'\r\n]{0,240}'|(?![^'\r\n]*:[ \t])[^'\r\n]*[\r\n]))(?!(?=:(?![ \t\r\n])(?:(?!:[ \t])[^ \t"'#\r\n]){0,240}[ \t]*(?:#[^\r\n]*)?(?=[\r\n])(?:\r?\n|\r(?!\n))(?:[ \t]*(?:#[^\r\n]*)?(?:\r?\n|\r(?!\n)))*[ \t]*:)(?<=(?:^|[\r\n])[ \t]{0,160}(?:-[ \t]+)?\?[ \t](?:[&!][^\s"'`]{0,80}[ \t]{1,40}){0,2}[A-Za-z0-9_-]{1,240}))((?:["']?\s*=|\s*:(?!(?:[ \t]+[&!][^\s"'`]*){0,2}(?:[ \t]+#[^\r\n]*)?[ \t]*(?:[\r\n]|$))|["']\s*:(?!(?=[ \t]+[&!#])(?:[ \t]+[&!][^\s"'`]*){0,2}(?:[ \t]+#[^\r\n]*)?[ \t]*(?:[\r\n]|$)))\s*)(?!(?:[&!][^\s"'`]*[ \t]+){3})(?!(?:[&!][^\s"'`]*[ \t]+)*[>|][-+0-9]*(?:[ \t]*#[^\r\n]*)?[ \t]*(?:[\r\n]|$))(?:(?<=:[ \t]*)(?:[&!][^\s"'`]*[ \t]+){1,2})?(?:(["'`])(?:(?!\3)[^\\]|\\[\s\S]|\\$)*(\3|$)|(Bearer|bearer|BEARER|Basic|basic|BASIC)\s+[A-Za-z0-9._~+/=-]+|(?![>|][-+0-9]*(?:[ \t]*#[^\r\n]*)?[ \t]*(?:[\r\n]|$))(?!(?:Bearer|bearer|BEARER|Basic|basic|BASIC)\b|\[redacted\])[^\s"',}]+)/g, (_, name, sep, q, close, scheme) => q ? `${name}${sep}${q}${REDACTED}${close}` : scheme ? `${name}${sep}${scheme} ${REDACTED}` : `${name}${sep}${REDACTED}`, /Token|Secret|Pass|Key|Authorization/],
  // The explicit key's gap form (#496, #500): a `? name` line whose value sits on its `:` line,
  // past a trailing comment and any blank or comment lines. It runs AFTER the two rules above,
  // so the comment's own text is read by them first: a match spans the comment, the replacement
  // writes it back, and the scan continues after the value, so text a match swallows is never
  // read again (#500 served a credential in the comment that way). Both the trailing comment and
  // each gap line end at their own line end, so each matches whole and cannot back up into a
  // colon inside it (which once made a comment line the value, #500), and the `:` that ends the
  // gap must be the first non-blank character of its own line: a colon mid-line is not a
  // separator, and a `? name` line with nothing after it is not a key line here. The name may be
  // unquoted with colons in it (`? password:primary`: one token, a colon with no blank after it),
  // and a quoted one whose quote closes past the bound or not at all is opaque: both are taken
  // whole, so the value under the `:` line is hidden and remembered and no part of the name is (a
  // bound is 240 characters; an opaque name is 241 or more, or unclosed on its line).
  [/(?=[A-Za-z0-9"'])(?:(?<![A-Za-z0-9_-])|(?<=(?<![A-Za-z0-9_-])-{1,2})|(?<=\\[nrt]))((?:(?<!\\)"(?=[^"\r\n]*?(?<![A-Za-z0-9_-])(?:[A-Za-z0-9]+[_-])*(?:passphrase|passw(?:or)?d|pass|secret(?:[_-](?:access[_-])?key)?|token|api[_-]?key|private[_-]?key|authorization)(?![A-Za-z0-9_-]))[^"\r\n]*"|(?<!\\)'(?=[^'\r\n]*?(?<![A-Za-z0-9_-])(?:[A-Za-z0-9]+[_-])*(?:passphrase|passw(?:or)?d|pass|secret(?:[_-](?:access[_-])?key)?|token|api[_-]?key|private[_-]?key|authorization)(?![A-Za-z0-9_-]))[^'\r\n]*')|(?:[A-Za-z0-9]+[_-])*(?:passphrase|passw(?:or)?d|pass|secret(?:[_-](?:access[_-])?key)?|token|api[_-]?key|private[_-]?key|authorization)(?:(?!:[ \t])[^ \t"'#\r\n]){0,16}|(?<=(?:^|[\r\n])[ \t]{0,256}(?:-[ \t]+)?\?[ \t](?:[&!][^\s"'`]{0,80}[ \t]{1,40}){0,2}[ \t]{0,256})(?:[A-Za-z0-9]+[_-])*(?:passphrase|passw(?:or)?d|pass|secret(?:[_-](?:access[_-])?key)?|token|api[_-]?key|private[_-]?key|authorization)(?:(?!:[ \t])[^ \t"'#\r\n])*|(?:"[^"\r\n]{241,}|'[^'\r\n]{241,}|"[^"\r\n]{0,}(?=[ \t]{0,64}(?:#[^\r\n]*)?[\r\n])|'[^'\r\n]{0,}(?=[ \t]{0,64}(?:#[^\r\n]*)?[\r\n])))((?:["']?[ \t]*(?:#[^\r\n]*)?(?=[\r\n])(?<=(?:^|[\r\n])[ \t]*(?:-[ \t]+)?\?[ \t][^\r\n]*)(?:\r?\n|\r(?!\n))(?:[ \t]*(?:#[^\r\n]*)?(?:\r?\n|\r(?!\n)))*[ \t]*:(?!(?:[ \t]+[&!][^\s"'`]*){0,2}(?:[ \t]+#[^\r\n]*)?[ \t]*(?:[\r\n]|$)))[ \t]*)(?!(?:[&!][^\s"'`]*[ \t]+){3})(?!(?:[&!][^\s"'`]*[ \t]+)*[>|][-+0-9]*(?:[ \t]*#[^\r\n]*)?[ \t]*(?:[\r\n]|$))(?:(?<=:[ \t]*)(?:[&!][^\s"'`]*[ \t]+){1,2})?(?:(["'`])(?:(?!\3)[^\\]|\\[\s\S]|\\$)*(\3|$)|(Bearer|Basic)\s+[A-Za-z0-9._~+/=-]+|(?![>|][-+0-9]*(?:[ \t]*#[^\r\n]*)?[ \t]*(?:[\r\n]|$))(?!Bearer\b|Basic\b|\[redacted\])[^\s"',}]+)/gi, (_, name, sep, q, close, scheme) => q ? `${name}${sep}${q}${REDACTED}${close}` : scheme ? `${name}${sep}${scheme} ${REDACTED}` : `${name}${sep}${REDACTED}`, /[:=]/],
  [/(?=[A-Za-z0-9"'])(?:(?<![A-Za-z0-9_-])|(?<=(?<![A-Za-z0-9_-])-{1,2})|(?<=\\[nrt]))((?:(?<!\\)"(?=[^"\r\n]*?(?<![A-Za-z0-9_-])(?:[A-Za-z][a-z0-9]*(?![a-z0-9])(?:[A-Z][a-z0-9]*(?![a-z0-9]))*?(?:Token|Secret(?:(?:Access)?Key)?|Passw(?:or)?d|Passphrase|Pass|ApiKey|PrivateKey|Authorization)|(?:api|private)Key)(?![A-Za-z0-9_-]))[^"\r\n]*"|(?<!\\)'(?=[^'\r\n]*?(?<![A-Za-z0-9_-])(?:[A-Za-z][a-z0-9]*(?![a-z0-9])(?:[A-Z][a-z0-9]*(?![a-z0-9]))*?(?:Token|Secret(?:(?:Access)?Key)?|Passw(?:or)?d|Passphrase|Pass|ApiKey|PrivateKey|Authorization)|(?:api|private)Key)(?![A-Za-z0-9_-]))[^'\r\n]*')|(?:[A-Za-z][a-z0-9]*(?![a-z0-9])(?:[A-Z][a-z0-9]*(?![a-z0-9]))*?(?:Token|Secret(?:(?:Access)?Key)?|Passw(?:or)?d|Passphrase|Pass|ApiKey|PrivateKey|Authorization)|(?:api|private)Key)(?:(?!:[ \t])[^ \t"'#\r\n]){0,16}|(?<=(?:^|[\r\n])[ \t]{0,256}(?:-[ \t]+)?\?[ \t](?:[&!][^\s"'`]{0,80}[ \t]{1,40}){0,2}[ \t]{0,256})(?:[A-Za-z][a-z0-9]*(?![a-z0-9])(?:[A-Z][a-z0-9]*(?![a-z0-9]))*?(?:Token|Secret(?:(?:Access)?Key)?|Passw(?:or)?d|Passphrase|Pass|ApiKey|PrivateKey|Authorization)|(?:api|private)Key)(?:(?!:[ \t])[^ \t"'#\r\n])*|(?:"[^"\r\n]{241,}|'[^'\r\n]{241,}|"[^"\r\n]{0,}(?=[ \t]{0,64}(?:#[^\r\n]*)?[\r\n])|'[^'\r\n]{0,}(?=[ \t]{0,64}(?:#[^\r\n]*)?[\r\n])))((?:["']?[ \t]*(?:#[^\r\n]*)?(?=[\r\n])(?<=(?:^|[\r\n])[ \t]*(?:-[ \t]+)?\?[ \t][^\r\n]*)(?:\r?\n|\r(?!\n))(?:[ \t]*(?:#[^\r\n]*)?(?:\r?\n|\r(?!\n)))*[ \t]*:(?!(?:[ \t]+[&!][^\s"'`]*){0,2}(?:[ \t]+#[^\r\n]*)?[ \t]*(?:[\r\n]|$)))[ \t]*)(?!(?:[&!][^\s"'`]*[ \t]+){3})(?!(?:[&!][^\s"'`]*[ \t]+)*[>|][-+0-9]*(?:[ \t]*#[^\r\n]*)?[ \t]*(?:[\r\n]|$))(?:(?<=:[ \t]*)(?:[&!][^\s"'`]*[ \t]+){1,2})?(?:(["'`])(?:(?!\3)[^\\]|\\[\s\S]|\\$)*(\3|$)|(Bearer|bearer|BEARER|Basic|basic|BASIC)\s+[A-Za-z0-9._~+/=-]+|(?![>|][-+0-9]*(?:[ \t]*#[^\r\n]*)?[ \t]*(?:[\r\n]|$))(?!(?:Bearer|bearer|BEARER|Basic|basic|BASIC)\b|\[redacted\])[^\s"',}]+)/g, (_, name, sep, q, close, scheme) => q ? `${name}${sep}${q}${REDACTED}${close}` : scheme ? `${name}${sep}${scheme} ${REDACTED}` : `${name}${sep}${REDACTED}`, /Token|Secret|Pass|Key|Authorization/],
  // An unclosed quoted explicit key with a no-space colon on its line (`? "password:hunter2`):
  // the tail reads as the value; mask it to the line end here, text only. The clean-close skip
  // uses the opening quote only, so a mismatched quote cannot pass. A quote of the other kind
  // inside the name is part of it (`? "user's_password:hunter2`, #530): the scan before the
  // credential and the `:` may cross it, or the line would serve its value.
  [/(^|[\r\n])((?:[ \t]*(?:-[ \t]+)?\?[ \t](?:[&!][^\s"'`]{0,80}[ \t]+){0,2})(["'])(?=(?:(?!\3)[^\r\n:])*?(?:(?<![A-Za-z0-9_-])|(?<=(?<![A-Za-z0-9_-])-{1,2})|(?<=\\[nrt]))(?:[A-Za-z0-9]+[_-])*(?:passphrase|passw(?:or)?d|pass|secret(?:[_-](?:access[_-])?key)?|token|api[_-]?key|private[_-]?key|authorization))(?:(?!\3)[^\r\n:])*:(?![ \t])(?![^"'\r\n]*(?<!\\)\3[ \t]*(?::[^\r\n]*|#[^\r\n]*)?(?=[\r\n]|$)))([^\r\n]+)(?=[\r\n]|$)/g, (_, nl, prefix) => `${nl}${prefix}${REDACTED}`, /:/],
  [/(^|[\r\n])((?:[ \t]*(?:-[ \t]+)?\?[ \t](?:[&!][^\s"'`]{0,80}[ \t]+){0,2})(["'])(?=(?:(?!\3)[^\r\n:])*?(?:(?<![A-Za-z0-9_-])|(?<=(?<![A-Za-z0-9_-])-{1,2})|(?<=\\[nrt]))(?:[A-Za-z][a-z0-9]*(?![a-z0-9])(?:[A-Z][a-z0-9]*(?![a-z0-9]))*?(?:Token|Secret(?:(?:Access)?Key)?|Passw(?:or)?d|Passphrase|Pass|ApiKey|PrivateKey|Authorization)|(?:api|private)Key))(?:(?!\3)[^\r\n:])*:(?![ \t])(?![^"'\r\n]*(?<!\\)\3[ \t]*(?::[^\r\n]*|#[^\r\n]*)?(?=[\r\n]|$)))([^\r\n]+)(?=[\r\n]|$)/g, (_, nl, prefix) => `${nl}${prefix}${REDACTED}`, /:/],
  // JSON inside a JSON string (`{\"password\": \"…\"}`): the value runs to its escaped closing
  // quote, its own escapes doubled, or to a bare quote that ends the outer string.
  [/(?=[A-Za-z0-9])(?:(?<![A-Za-z0-9_-])|(?<=(?<![A-Za-z0-9_-])-{1,2})|(?<=\\[nrt]))((?:[A-Za-z0-9]+[_-])*(?:passphrase|passw(?:or)?d|pass|secret(?:[_-](?:access[_-])?key)?|token|api[_-]?key|private[_-]?key|authorization))(\\"\s*:\s*)\\"((?:[^\\"]|\\[^\\"]|\\\\(?:\\[\s\S]|\\$|[^\\]|$)|\\$)*)(\\"|"|$)/gi, (_, name, sep, value, close) => `${name}${sep}\\"${REDACTED}${close}`, /\\"/],
  [/(?=[A-Za-z0-9])(?:(?<![A-Za-z0-9_-])|(?<=(?<![A-Za-z0-9_-])-{1,2})|(?<=\\[nrt]))((?:[A-Za-z][a-z0-9]*(?![a-z0-9])(?:[A-Z][a-z0-9]*(?![a-z0-9]))*?(?:Token|Secret(?:(?:Access)?Key)?|Passw(?:or)?d|Passphrase|Pass|ApiKey|PrivateKey|Authorization)|(?:api|private)Key))(\\"\s*:\s*)\\"((?:[^\\"]|\\[^\\"]|\\\\(?:\\[\s\S]|\\$|[^\\]|$)|\\$)*)(\\"|"|$)/g, (_, name, sep, value, close) => `${name}${sep}\\"${REDACTED}${close}`, /\\"/],
  CONTEXT_FREE_TEXT[1],
  // A scheme in another case with no name before it ("bearer x9…") hides only a token-shaped word:
  // 16+ characters of the token alphabet with a digit, so "bearer bonds" and "basic steps" stay
  // prose. A run still open at the end of the text is hidden until it closes, so a token streamed
  // in parts shows no prefix.
  CONTEXT_FREE_TEXT[2],
  [/\b(bearer|basic)\s+[A-Za-z0-9._~+/=-]+$/i, (_, scheme) => `${scheme} ${REDACTED}`],
  CONTEXT_FREE_TEXT[3],
  // Standalone sk- credentials (the contract above): a whole key, then a still-open run at the end.
  CONTEXT_FREE_TEXT[4],
  [/(?:(?<![A-Za-z0-9_-])|(?<=\\[nrt]))sk-[A-Za-z0-9_-]+$/, () => REDACTED],
  // A line a cut padded with blanks (#406 F-B): a run of blanks as long as the keep is the cut's
  // padding, not text. Its head is gone — the name on it cannot be read (a child key arrives as
  // "pass" and "word:") — so once the line has ended it is hidden whole, and while it is still
  // arriving (a growing buffer's last line, OPEN_END) its rest is withheld, as the value that
  // completes it is not remembered yet (#406's last frame). It runs LAST, on purpose: a padded line
  // that is a key line still names the value on the lines under it, and the rules above hide that
  // value first; hiding this line first would destroy the name and leave the value orphaned and
  // served, however the deltas were split (#406 CLASS). A pad-only line is the blank line the cut
  // padded: it holds nothing to hide, and the rules above read its blanks as the blank line it is
  // (a key line skips it to its value).
  [/^[^\n]*$/gm, (line2, at2, all) => {
    const pad = /(?<![ \t])[ \t]{4096,}/.exec(line2);
    if (!pad) return line2;
    if (!/[^ \t]/.test(line2)) return " ";
    return OPEN_END && at2 + line2.length === all.length ? line2.slice(0, pad.index + pad[0].length) : REDACTED;
  }, /(?<![ \t])[ \t]{4096,}/]
];
var YAML_KEY = [
  /(^|\r\n|\r(?!\n)|\n)(?=[^\r\n]*:[\x00-\x09\x0B\x0C\x0E-\x20\x7F-\xA0\xAD\u061C\u1680\u180E\u2000-\u200F\u2028-\u202F\u205F-\u2064\u3000\uFEFF]*[&!>|])(?=([ \t]*))\2([^\r\n]*?(?=[A-Za-z0-9"'])(?:(?<![A-Za-z0-9_-])|(?<=(?<![A-Za-z0-9_-])-{1,2})|(?<=\\[nrt])))((?:(?:(?<!\\)"(?=[^"\r\n]*?(?<![A-Za-z0-9_-])(?:[A-Za-z0-9]+[_-])*(?:passphrase|passw(?:or)?d|pass|secret(?:[_-](?:access[_-])?key)?|token|api[_-]?key|private[_-]?key|authorization)(?![A-Za-z0-9_-]))[^"\r\n]*"|(?<!\\)'(?=[^'\r\n]*?(?<![A-Za-z0-9_-])(?:[A-Za-z0-9]+[_-])*(?:passphrase|passw(?:or)?d|pass|secret(?:[_-](?:access[_-])?key)?|token|api[_-]?key|private[_-]?key|authorization)(?![A-Za-z0-9_-]))[^'\r\n]*')|(?:[A-Za-z0-9]+[_-])*(?:passphrase|passw(?:or)?d|pass|secret(?:[_-](?:access[_-])?key)?|token|api[_-]?key|private[_-]?key|authorization)))((?:[\x00-\x09\x0B\x0C\x0E-\x20\x7F-\xA0\xAD\u061C\u1680\u180E\u2000-\u200F\u2028-\u202F\u205F-\u2064\u3000\uFEFF]*["'])?[\x00-\x09\x0B\x0C\x0E-\x20\x7F-\xA0\xAD\u061C\u1680\u180E\u2000-\u200F\u2028-\u202F\u205F-\u2064\u3000\uFEFF]*:[\x00-\x09\x0B\x0C\x0E-\x20\x7F-\xA0\xAD\u061C\u1680\u180E\u2000-\u200F\u2028-\u202F\u205F-\u2064\u3000\uFEFF]*(?:[&!][^&!\r\n\x00-\x09\x0B\x0C\x0E-\x20\x7F-\xA0\xAD\u061C\u1680\u180E\u2000-\u200F\u2028-\u202F\u205F-\u2064\u3000\uFEFF]*[\x00-\x09\x0B\x0C\x0E-\x20\x7F-\xA0\xAD\u061C\u1680\u180E\u2000-\u200F\u2028-\u202F\u205F-\u2064\u3000\uFEFF]*){0,3}[>|][-+0-9]*[\x00-\x09\x0B\x0C\x0E-\x20\x7F-\xA0\xAD\u061C\u1680\u180E\u2000-\u200F\u2028-\u202F\u205F-\u2064\u3000\uFEFF]*(?:#[^\r\n]*)?(?=[\r\n]|$))/gi,
  /(^|\r\n|\r(?!\n)|\n)(?=[^\r\n]*:[\x00-\x09\x0B\x0C\x0E-\x20\x7F-\xA0\xAD\u061C\u1680\u180E\u2000-\u200F\u2028-\u202F\u205F-\u2064\u3000\uFEFF]*[&!>|])(?=([ \t]*))\2([^\r\n]*?(?=[A-Za-z0-9"'])(?:(?<![A-Za-z0-9_-])|(?<=(?<![A-Za-z0-9_-])-{1,2})|(?<=\\[nrt])))((?:(?:(?<!\\)"(?=[^"\r\n]*?(?<![A-Za-z0-9_-])(?:[A-Za-z][a-z0-9]*(?![a-z0-9])(?:[A-Z][a-z0-9]*(?![a-z0-9]))*?(?:Token|Secret(?:(?:Access)?Key)?|Passw(?:or)?d|Passphrase|Pass|ApiKey|PrivateKey|Authorization)|(?:api|private)Key)(?![A-Za-z0-9_-]))[^"\r\n]*"|(?<!\\)'(?=[^'\r\n]*?(?<![A-Za-z0-9_-])(?:[A-Za-z][a-z0-9]*(?![a-z0-9])(?:[A-Z][a-z0-9]*(?![a-z0-9]))*?(?:Token|Secret(?:(?:Access)?Key)?|Passw(?:or)?d|Passphrase|Pass|ApiKey|PrivateKey|Authorization)|(?:api|private)Key)(?![A-Za-z0-9_-]))[^'\r\n]*')|(?:[A-Za-z][a-z0-9]*(?![a-z0-9])(?:[A-Z][a-z0-9]*(?![a-z0-9]))*?(?:Token|Secret(?:(?:Access)?Key)?|Passw(?:or)?d|Passphrase|Pass|ApiKey|PrivateKey|Authorization)|(?:api|private)Key)))((?:[\x00-\x09\x0B\x0C\x0E-\x20\x7F-\xA0\xAD\u061C\u1680\u180E\u2000-\u200F\u2028-\u202F\u205F-\u2064\u3000\uFEFF]*["'])?[\x00-\x09\x0B\x0C\x0E-\x20\x7F-\xA0\xAD\u061C\u1680\u180E\u2000-\u200F\u2028-\u202F\u205F-\u2064\u3000\uFEFF]*:[\x00-\x09\x0B\x0C\x0E-\x20\x7F-\xA0\xAD\u061C\u1680\u180E\u2000-\u200F\u2028-\u202F\u205F-\u2064\u3000\uFEFF]*(?:[&!][^&!\r\n\x00-\x09\x0B\x0C\x0E-\x20\x7F-\xA0\xAD\u061C\u1680\u180E\u2000-\u200F\u2028-\u202F\u205F-\u2064\u3000\uFEFF]*[\x00-\x09\x0B\x0C\x0E-\x20\x7F-\xA0\xAD\u061C\u1680\u180E\u2000-\u200F\u2028-\u202F\u205F-\u2064\u3000\uFEFF]*){0,3}[>|][-+0-9]*[\x00-\x09\x0B\x0C\x0E-\x20\x7F-\xA0\xAD\u061C\u1680\u180E\u2000-\u200F\u2028-\u202F\u205F-\u2064\u3000\uFEFF]*(?:#[^\r\n]*)?(?=[\r\n]|$))/g,
  /(^|\r\n|\r(?!\n)|\n)(?=(?:(?![\x00-\x09\x0B\x0C\x0E-\x20\x7F-\xA0\xAD\u061C\u1680\u180E\u2000-\u200F\u2028-\u202F\u205F-\u2064\u3000\uFEFF]*(?:#|[\r\n]|$))[^\r\n]*(?:\r\n|\r(?!\n)|\n)(?:[\x00-\x09\x0B\x0C\x0E-\x20\x7F-\xA0\xAD\u061C\u1680\u180E\u2000-\u200F\u2028-\u202F\u205F-\u2064\u3000\uFEFF]*(?:#[^\r\n]*)?(?:\r\n|\r(?!\n)|\n))*|[^\r\n]*(?:\r\n|\r|\n))[\x00-\x09\x0B\x0C\x0E-\x20\x7F-\xA0\xAD\u061C\u1680\u180E\u2000-\u200F\u2028-\u202F\u205F-\u2064\u3000\uFEFF]*:[\x00-\x09\x0B\x0C\x0E-\x20\x7F-\xA0\xAD\u061C\u1680\u180E\u2000-\u200F\u2028-\u202F\u205F-\u2064\u3000\uFEFF]*(?:[&!][^&!\r\n\x00-\x09\x0B\x0C\x0E-\x20\x7F-\xA0\xAD\u061C\u1680\u180E\u2000-\u200F\u2028-\u202F\u205F-\u2064\u3000\uFEFF]*[\x00-\x09\x0B\x0C\x0E-\x20\x7F-\xA0\xAD\u061C\u1680\u180E\u2000-\u200F\u2028-\u202F\u205F-\u2064\u3000\uFEFF]*){0,3}[>|][-+0-9]*[\x00-\x09\x0B\x0C\x0E-\x20\x7F-\xA0\xAD\u061C\u1680\u180E\u2000-\u200F\u2028-\u202F\u205F-\u2064\u3000\uFEFF]*(?:#[^\r\n]*)?(?=[\r\n]|$))(?=((?:(?=([ \t]*))\3(?=[^\r\n]*(?:\r\n|\r|\n)(?:[\x00-\x09\x0B\x0C\x0E-\x20\x7F-\xA0\xAD\u061C\u1680\u180E\u2000-\u200F\u2028-\u202F\u205F-\u2064\u3000\uFEFF]*(?:#[^\r\n]*)?(?:\r\n|\r(?!\n)|\n))*\3[\x00-\x09\x0B\x0C\x0E-\x20\x7F-\xA0\xAD\u061C\u1680\u180E\u2000-\u200F\u2028-\u202F\u205F-\u2064\u3000\uFEFF]*:))?))([^\r\n]*?(?=[A-Za-z0-9"'])(?:(?<![A-Za-z0-9_-])|(?<=(?<![A-Za-z0-9_-])-{1,2})|(?<=\\[nrt])))((?:(?:(?<!\\)"(?=[^"\r\n]*?(?<![A-Za-z0-9_-])(?:[A-Za-z0-9]+[_-])*(?:passphrase|passw(?:or)?d|pass|secret(?:[_-](?:access[_-])?key)?|token|api[_-]?key|private[_-]?key|authorization)(?![A-Za-z0-9_-]))[^"\r\n]*"|(?<!\\)'(?=[^'\r\n]*?(?<![A-Za-z0-9_-])(?:[A-Za-z0-9]+[_-])*(?:passphrase|passw(?:or)?d|pass|secret(?:[_-](?:access[_-])?key)?|token|api[_-]?key|private[_-]?key|authorization)(?![A-Za-z0-9_-]))[^'\r\n]*')|(?:[A-Za-z0-9]+[_-])*(?:passphrase|passw(?:or)?d|pass|secret(?:[_-](?:access[_-])?key)?|token|api[_-]?key|private[_-]?key|authorization)(?:(?!:[ \t])[^ \t"'#\r\n]){0,16}|(?<=(?:^|[\r\n])[ \t]{0,256}(?:-[ \t]+)?\?[ \t](?:[&!][^\s"'`]{0,80}[ \t]{1,40}){0,2}[ \t]{0,256})(?:[A-Za-z0-9]+[_-])*(?:passphrase|passw(?:or)?d|pass|secret(?:[_-](?:access[_-])?key)?|token|api[_-]?key|private[_-]?key|authorization)(?:(?!:[ \t])[^ \t"'#\r\n])*|(?:"[^"\r\n]{241,}|'[^'\r\n]{241,}|"[^"\r\n]{0,}(?=[ \t]{0,64}(?:#[^\r\n]*)?[\r\n])|'[^'\r\n]{0,}(?=[ \t]{0,64}(?:#[^\r\n]*)?[\r\n]))))((?:[\x00-\x09\x0B\x0C\x0E-\x20\x7F-\xA0\xAD\u061C\u1680\u180E\u2000-\u200F\u2028-\u202F\u205F-\u2064\u3000\uFEFF]*["'])?[\x00-\x09\x0B\x0C\x0E-\x20\x7F-\xA0\xAD\u061C\u1680\u180E\u2000-\u200F\u2028-\u202F\u205F-\u2064\u3000\uFEFF]*(?:#[^\r\n]*)?(?:\r\n|\r|\n)(?:[\x00-\x09\x0B\x0C\x0E-\x20\x7F-\xA0\xAD\u061C\u1680\u180E\u2000-\u200F\u2028-\u202F\u205F-\u2064\u3000\uFEFF]*(?:#[^\r\n]*)?(?:\r\n|\r(?!\n)|\n))*[\x00-\x09\x0B\x0C\x0E-\x20\x7F-\xA0\xAD\u061C\u1680\u180E\u2000-\u200F\u2028-\u202F\u205F-\u2064\u3000\uFEFF]*:[\x00-\x09\x0B\x0C\x0E-\x20\x7F-\xA0\xAD\u061C\u1680\u180E\u2000-\u200F\u2028-\u202F\u205F-\u2064\u3000\uFEFF]*(?:[&!][^&!\r\n\x00-\x09\x0B\x0C\x0E-\x20\x7F-\xA0\xAD\u061C\u1680\u180E\u2000-\u200F\u2028-\u202F\u205F-\u2064\u3000\uFEFF]*[\x00-\x09\x0B\x0C\x0E-\x20\x7F-\xA0\xAD\u061C\u1680\u180E\u2000-\u200F\u2028-\u202F\u205F-\u2064\u3000\uFEFF]*){0,3}[>|][-+0-9]*[\x00-\x09\x0B\x0C\x0E-\x20\x7F-\xA0\xAD\u061C\u1680\u180E\u2000-\u200F\u2028-\u202F\u205F-\u2064\u3000\uFEFF]*(?:#[^\r\n]*)?(?=[\r\n]|$))/gi,
  /(^|\r\n|\r(?!\n)|\n)(?=(?:(?![\x00-\x09\x0B\x0C\x0E-\x20\x7F-\xA0\xAD\u061C\u1680\u180E\u2000-\u200F\u2028-\u202F\u205F-\u2064\u3000\uFEFF]*(?:#|[\r\n]|$))[^\r\n]*(?:\r\n|\r(?!\n)|\n)(?:[\x00-\x09\x0B\x0C\x0E-\x20\x7F-\xA0\xAD\u061C\u1680\u180E\u2000-\u200F\u2028-\u202F\u205F-\u2064\u3000\uFEFF]*(?:#[^\r\n]*)?(?:\r\n|\r(?!\n)|\n))*|[^\r\n]*(?:\r\n|\r|\n))[\x00-\x09\x0B\x0C\x0E-\x20\x7F-\xA0\xAD\u061C\u1680\u180E\u2000-\u200F\u2028-\u202F\u205F-\u2064\u3000\uFEFF]*:[\x00-\x09\x0B\x0C\x0E-\x20\x7F-\xA0\xAD\u061C\u1680\u180E\u2000-\u200F\u2028-\u202F\u205F-\u2064\u3000\uFEFF]*(?:[&!][^&!\r\n\x00-\x09\x0B\x0C\x0E-\x20\x7F-\xA0\xAD\u061C\u1680\u180E\u2000-\u200F\u2028-\u202F\u205F-\u2064\u3000\uFEFF]*[\x00-\x09\x0B\x0C\x0E-\x20\x7F-\xA0\xAD\u061C\u1680\u180E\u2000-\u200F\u2028-\u202F\u205F-\u2064\u3000\uFEFF]*){0,3}[>|][-+0-9]*[\x00-\x09\x0B\x0C\x0E-\x20\x7F-\xA0\xAD\u061C\u1680\u180E\u2000-\u200F\u2028-\u202F\u205F-\u2064\u3000\uFEFF]*(?:#[^\r\n]*)?(?=[\r\n]|$))(?=((?:(?=([ \t]*))\3(?=[^\r\n]*(?:\r\n|\r|\n)(?:[\x00-\x09\x0B\x0C\x0E-\x20\x7F-\xA0\xAD\u061C\u1680\u180E\u2000-\u200F\u2028-\u202F\u205F-\u2064\u3000\uFEFF]*(?:#[^\r\n]*)?(?:\r\n|\r(?!\n)|\n))*\3[\x00-\x09\x0B\x0C\x0E-\x20\x7F-\xA0\xAD\u061C\u1680\u180E\u2000-\u200F\u2028-\u202F\u205F-\u2064\u3000\uFEFF]*:))?))([^\r\n]*?(?=[A-Za-z0-9"'])(?:(?<![A-Za-z0-9_-])|(?<=(?<![A-Za-z0-9_-])-{1,2})|(?<=\\[nrt])))((?:(?:(?<!\\)"(?=[^"\r\n]*?(?<![A-Za-z0-9_-])(?:[A-Za-z][a-z0-9]*(?![a-z0-9])(?:[A-Z][a-z0-9]*(?![a-z0-9]))*?(?:Token|Secret(?:(?:Access)?Key)?|Passw(?:or)?d|Passphrase|Pass|ApiKey|PrivateKey|Authorization)|(?:api|private)Key)(?![A-Za-z0-9_-]))[^"\r\n]*"|(?<!\\)'(?=[^'\r\n]*?(?<![A-Za-z0-9_-])(?:[A-Za-z][a-z0-9]*(?![a-z0-9])(?:[A-Z][a-z0-9]*(?![a-z0-9]))*?(?:Token|Secret(?:(?:Access)?Key)?|Passw(?:or)?d|Passphrase|Pass|ApiKey|PrivateKey|Authorization)|(?:api|private)Key)(?![A-Za-z0-9_-]))[^'\r\n]*')|(?:[A-Za-z][a-z0-9]*(?![a-z0-9])(?:[A-Z][a-z0-9]*(?![a-z0-9]))*?(?:Token|Secret(?:(?:Access)?Key)?|Passw(?:or)?d|Passphrase|Pass|ApiKey|PrivateKey|Authorization)|(?:api|private)Key)(?:(?!:[ \t])[^ \t"'#\r\n]){0,16}|(?<=(?:^|[\r\n])[ \t]{0,256}(?:-[ \t]+)?\?[ \t](?:[&!][^\s"'`]{0,80}[ \t]{1,40}){0,2}[ \t]{0,256})(?:[A-Za-z][a-z0-9]*(?![a-z0-9])(?:[A-Z][a-z0-9]*(?![a-z0-9]))*?(?:Token|Secret(?:(?:Access)?Key)?|Passw(?:or)?d|Passphrase|Pass|ApiKey|PrivateKey|Authorization)|(?:api|private)Key)(?:(?!:[ \t])[^ \t"'#\r\n])*|(?:"[^"\r\n]{241,}|'[^'\r\n]{241,}|"[^"\r\n]{0,}(?=[ \t]{0,64}(?:#[^\r\n]*)?[\r\n])|'[^'\r\n]{0,}(?=[ \t]{0,64}(?:#[^\r\n]*)?[\r\n]))))((?:[\x00-\x09\x0B\x0C\x0E-\x20\x7F-\xA0\xAD\u061C\u1680\u180E\u2000-\u200F\u2028-\u202F\u205F-\u2064\u3000\uFEFF]*["'])?[\x00-\x09\x0B\x0C\x0E-\x20\x7F-\xA0\xAD\u061C\u1680\u180E\u2000-\u200F\u2028-\u202F\u205F-\u2064\u3000\uFEFF]*(?:#[^\r\n]*)?(?:\r\n|\r|\n)(?:[\x00-\x09\x0B\x0C\x0E-\x20\x7F-\xA0\xAD\u061C\u1680\u180E\u2000-\u200F\u2028-\u202F\u205F-\u2064\u3000\uFEFF]*(?:#[^\r\n]*)?(?:\r\n|\r(?!\n)|\n))*[\x00-\x09\x0B\x0C\x0E-\x20\x7F-\xA0\xAD\u061C\u1680\u180E\u2000-\u200F\u2028-\u202F\u205F-\u2064\u3000\uFEFF]*:[\x00-\x09\x0B\x0C\x0E-\x20\x7F-\xA0\xAD\u061C\u1680\u180E\u2000-\u200F\u2028-\u202F\u205F-\u2064\u3000\uFEFF]*(?:[&!][^&!\r\n\x00-\x09\x0B\x0C\x0E-\x20\x7F-\xA0\xAD\u061C\u1680\u180E\u2000-\u200F\u2028-\u202F\u205F-\u2064\u3000\uFEFF]*[\x00-\x09\x0B\x0C\x0E-\x20\x7F-\xA0\xAD\u061C\u1680\u180E\u2000-\u200F\u2028-\u202F\u205F-\u2064\u3000\uFEFF]*){0,3}[>|][-+0-9]*[\x00-\x09\x0B\x0C\x0E-\x20\x7F-\xA0\xAD\u061C\u1680\u180E\u2000-\u200F\u2028-\u202F\u205F-\u2064\u3000\uFEFF]*(?:#[^\r\n]*)?(?=[\r\n]|$))/g
];
function yamlBlockEnd(s, at2, indent) {
  const eol = s.startsWith("\r\n", at2) ? "\r\n" : s.charAt(at2);
  let end = at2;
  while (eol && s.startsWith(eol, end)) {
    let from = end + eol.length;
    if (eol === "\r" && s[from] === "\n") from++;
    let next = s.indexOf(eol, from);
    if (next < 0) next = s.length;
    const lead = /^[\s\x00-\x08\x0E-\x1F\x7F-\x9F\xAD\u061C\u180E\u200B-\u200F\u202A-\u202E\u2060-\u2064]*/.exec(s.slice(from, next))[0];
    if (from + lead.length < next && /^ *$/.test(lead) && indent.startsWith(lead)) break;
    end = next;
  }
  return end;
}
function redactYamlBlocks(s) {
  let out = s;
  for (const re of YAML_KEY) {
    let done = "";
    let from = 0;
    re.lastIndex = 0;
    for (let m = re.exec(out); m; m = re.exec(out)) {
      const at2 = m.index + m[0].length;
      const end = yamlBlockEnd(out, at2, m[2]);
      const block = out.slice(at2, end);
      done += `${out.slice(from, at2)}${/\S/.test(block) ? `${block.match(/^(?:\r\n?|\n)/)[0]}${m[2]}  ${REDACTED}` : block}`;
      from = re.lastIndex = end;
    }
    out = `${done}${out.slice(from)}`;
  }
  return out;
}
var KEY_NAME_LOWER = /(?:(?<![A-Za-z0-9_-])|(?<=[_-]))(?:[A-Za-z0-9]+[_-])*(?:passphrase|passw(?:or)?d|pass|secret(?:[_-](?:access[_-])?key)?|token|api[_-]?key|private[_-]?key|authorization)(?![A-Za-z0-9_-])/i;
var KEY_NAME_CAMEL = /(?:(?<![A-Za-z0-9_-])|(?<=[_-]))(?:[A-Za-z][a-z0-9]*(?![a-z0-9])(?:[A-Z][a-z0-9]*(?![a-z0-9]))*?(?:Token|Secret(?:(?:Access)?Key)?|Passw(?:or)?d|Passphrase|Pass|ApiKey|PrivateKey|Authorization)|(?:api|private)Key)(?![A-Za-z0-9_-])/;
var KEY_PROPS = /^(?:[&!][^\s"'`]*[ \t]+){0,2}/;
var KEY_BLOCK = /^[>|][-+0-9]*[ \t]*(?:#[^\r\n]*)?$/;
function explicitKeyName(text) {
  const tail = text.slice(KEY_PROPS.exec(text)[0].length);
  const quote = tail[0];
  if (quote === '"' || quote === "'") {
    for (let i = 1; i < tail.length; i++) {
      if (quote === '"' && tail[i] === "\\") i++;
      else if (tail[i] === quote && quote === "'" && tail[i + 1] === "'") i++;
      else if (tail[i] === quote) return tail.slice(1, i);
    }
    return tail.slice(1);
  }
  return /^\S*/.exec(tail)[0];
}
function credentialName(name) {
  if (name.includes("\\")) return true;
  const plain = INVISIBLE_GATE.test(name) ? name.replace(INVISIBLE, "") : name;
  return KEY_NAME_LOWER.test(plain) || KEY_NAME_CAMEL.test(plain);
}
function explicitLineValue(content) {
  const item = content.replace(/^(?:-[ \t]+)+/, "");
  const child = /^[^ \t"'][^:]*?:[ \t]+(\S.*)$/.exec(item);
  const text = child ? child[1] : item;
  const quoted2 = /^(["'`])((?:\\.|(?!\1)[^\\])*?)\1/.exec(text);
  if (quoted2) return quoted2[2];
  const first = /^(?:[&!][^\s"'`]*[ \t]+)*([^\s"'`]+)/.exec(text);
  return first ? first[1] : "";
}
function explicitColonHits(s, line2, start, lineEnd, at2 = line2.indexOf(":")) {
  const blanks = /^[ \t]*/.exec(line2.slice(at2 + 1))[0];
  const props = KEY_PROPS.exec(line2.slice(at2 + 1 + blanks.length))[0];
  const rest = line2.slice(at2 + 1 + blanks.length + props.length);
  const hits = [];
  if (rest && rest[0] !== "#" && !KEY_BLOCK.test(rest)) {
    hits.push({ start, end: lineEnd, text: `${line2.slice(0, at2 + 1)}${blanks}${REDACTED}`, value: explicitLineValue(rest), ended: lineEnd });
    return hits;
  }
  let cursor = lineEnd;
  if (s.startsWith("\r\n", cursor)) cursor += 2;
  else if (s[cursor] === "\r" || s[cursor] === "\n") cursor += 1;
  else return hits;
  const indent = /^[ \t]*/.exec(line2)[0].length;
  let first = true;
  while (cursor < s.length) {
    let end = cursor;
    while (end < s.length && s[end] !== "\r" && s[end] !== "\n") end++;
    const body = s.slice(cursor, end);
    const lead = /^[ \t]*/.exec(body)[0];
    const content = body.slice(lead.length);
    if (!content || content[0] === "#") {
    } else if (lead.length > indent) {
      hits.push({ start: cursor, end, text: `${lead}${REDACTED}`, value: first ? explicitLineValue(content) : "", ended: end });
      first = false;
    } else break;
    if (s.startsWith("\r\n", end)) cursor = end + 2;
    else cursor = end + 1;
  }
  return hits;
}
function explicitKeyHits(s) {
  if (!s.includes("?")) return [];
  const hits = [];
  const keyLine = /(^|[\r\n])([ \t]*)(?:-[ \t]+)*\?[ \t]([^\r\n]*)/g;
  let covered = 0;
  for (let m = keyLine.exec(s); m; m = keyLine.exec(s)) {
    if (m.index < covered) continue;
    if (!credentialName(explicitKeyName(m[3]))) {
      const rest = m[3].slice(KEY_PROPS.exec(m[3])[0].length).replace(/(?:^|[ \t])#.*$/, "");
      if (!credentialName(rest)) continue;
    }
    const plain = m[3].slice(KEY_PROPS.exec(m[3])[0].length).replace(/(?:^|[ \t])#.*$/, "");
    const several = !/^["']/.test(plain) && /\S[ \t]+\S/.test(plain);
    const opaque = explicitKeyName(m[3]).includes("\\");
    const nested = /^(?:-[ \t]+){2}/.test(m[0].slice(m[1].length + m[2].length));
    const keyIndent = m[2].length;
    let cursor = m.index + m[0].length;
    if (s.startsWith("\r\n", cursor)) cursor += 2;
    else if (s[cursor] === "\r" || s[cursor] === "\n") cursor += 1;
    else continue;
    let seen = false;
    while (cursor < s.length) {
      let end = cursor;
      while (end < s.length && s[end] !== "\r" && s[end] !== "\n") end++;
      const line2 = s.slice(cursor, end);
      const lead = /^[ \t]*/.exec(line2)[0];
      const content = line2.slice(lead.length);
      if (content && content[0] === ":") {
        if (seen || several || opaque || nested || lead.length < m[0].length - m[1].length - m[3].length - 2) hits.push(...explicitColonHits(s, line2, cursor, end).map((hit) => ({ ...hit, nested })));
        break;
      }
      if (content && content[0] !== "#" && lead.length > keyIndent) {
        hits.push({ start: cursor, end, text: `${lead}${REDACTED}`, value: explicitLineValue(content), ended: end, nested });
        seen = true;
      } else if (content && content[0] !== "#" && lead.length <= keyIndent) break;
      if (s.startsWith("\r\n", end)) cursor = end + 2;
      else cursor = end + 1;
    }
    if (hits.length) covered = Math.max(covered, hits[hits.length - 1].end);
  }
  return hits;
}
function escapedKeyHits(s) {
  if (!s.includes("\\")) return [];
  const hits = [];
  let end = -1;
  const keys = /(^|[\r\n]|[{[,])([ \t]*(?:-[ \t]+)*(?:\?[ \t]+)?(?:[&!][^\s"'`,[\]{}]*[ \t]+){0,2})("(?:[^"\\\r\n]|\\[^\r\n])*")[ \t]*:/g;
  for (const m of s.matchAll(keys)) {
    if (!m[3].includes("\\")) continue;
    const start = m.index + m[1].length;
    if (start > end) for (end = start; end < s.length && s[end] !== "\r" && s[end] !== "\n"; ) end++;
    const line2 = s.slice(start, end);
    const at2 = m[0].length - m[1].length - 1;
    if (/^[{[,]$/.test(m[1])) {
      const rest = line2.slice(at2 + 1);
      const blanks = /^[ \t]*/.exec(rest)[0].length;
      const from = blanks + /^(?:[&!][^\s"'`,[\]{}]*[ \t]+){0,2}/.exec(rest.slice(blanks))[0].length;
      const value = rest[from] === "#" ? void 0 : /^(?:"(?:[^"\\]|\\.)*(?:"|$)|'(?:[^']|'')*(?:'|$)|[^\s,}\]]+)/.exec(rest.slice(from))?.[0];
      if (value) hits.push({ start: start + at2 + 1 + from, end: start + at2 + 1 + from + value.length, text: REDACTED, value: explicitLineValue(value), ended: end });
      else hits.push(...explicitColonHits(s, line2, start, end, at2));
    } else {
      hits.push(...explicitColonHits(s, line2, start, end, at2));
    }
  }
  return hits;
}
function redactExplicitKeyValues(s) {
  const hits = [...explicitKeyHits(s), ...escapedKeyHits(s)];
  if (!hits.length) return s;
  hits.sort((a, b) => a.start - b.start);
  let out = "";
  let from = 0;
  for (const hit of hits) {
    if (hit.start < from) continue;
    out += `${s.slice(from, hit.start)}${hit.text}`;
    from = hit.end;
  }
  return out + s.slice(from);
}
function redactMalformedExplicitKeys(s) {
  if (!/\?[ \t]/.test(s)) return s;
  const keys = /(^|\r\n|\r(?!\n)|\n)([ \t]*)((?:-[ \t]+)+)?\?[ \t]+(?:[&!][^\s"'`]*[ \t]+){0,2}("(?:[^"\\\r\n]|\\[^\r\n])*"|'(?:[^'\r\n]|'')*')([^\r\n]*)/g;
  let done = "";
  let from = 0;
  for (let m = keys.exec(s); m; m = keys.exec(s)) {
    if (/^[ \t]*(?:#[^\r\n]*|:[^\r\n]*)?$/.test(m[5]) || !NAME_STEM.test(m[4] + m[5])) continue;
    const indent = m[2] + (m[3] ? " ".repeat(m[3].length) : "");
    const at2 = m.index + m[0].length;
    let end = yamlBlockEnd(s, at2, indent);
    const colon = /^(?:(?:\r\n|\r(?!\n)|\n)[ \t]*(?:#[^\r\n]*)?)*(?:\r\n|\r(?!\n)|\n)([ \t]*):[^\r\n]*/.exec(s.slice(end));
    if (colon && colon[1] === indent) {
      end += colon[0].length;
      end = yamlBlockEnd(s, end, indent);
    }
    const block = s.slice(at2, end);
    done += s.slice(from, at2) + (/\S/.test(block) ? `${block.match(/^(?:\r\n|\r|\n)/)[0]}${indent}  ${REDACTED}` : block);
    from = keys.lastIndex = end;
  }
  return done + s.slice(from);
}
function questionLineHits(s) {
  if (!s.includes("?")) return [];
  const hits = [];
  const keys = /(^|[\r\n])([ \t]*(?:-[ \t]+)*\?[ \t]+(?:[&!][^\s"'`]*[ \t]+){0,2})("(?:[^"\\\r\n]|\\[^\r\n])*"|'(?:[^'\r\n]|'')*'|[^ \t\r\n"'#]+)([^\r\n]*)/g;
  const credential = (text) => {
    const plain = INVISIBLE_GATE.test(text) ? text.replace(INVISIBLE, "") : text;
    return KEY_NAME_LOWER.test(plain) || KEY_NAME_CAMEL.test(plain);
  };
  for (const m of s.matchAll(keys)) {
    const tail = m[4];
    if (!tail.trim() || /^[ \t]*(?:#|:)/.test(tail)) continue;
    let keep = 0;
    if (!credential(m[3])) {
      keep = -1;
      for (const word of tail.matchAll(/"(?:[^"\\]|\\.)*"|'(?:[^']|'')*'|[^ \t]+/g)) {
        if (word[0].startsWith("#")) break;
        if (credential(word[0])) {
          keep = word.index + word[0].length;
          break;
        }
      }
      if (keep < 0) continue;
    }
    const rest = tail.slice(keep);
    const blanks = /^[ \t]*/.exec(rest)[0].length;
    if (!rest.slice(blanks)) continue;
    const start = m.index + m[0].length - tail.length + keep + blanks;
    hits.push({ start, end: m.index + m[0].length, value: explicitLineValue(rest.slice(blanks)) });
  }
  return hits;
}
function redactQuestionLines(s) {
  let out = "", from = 0;
  for (const hit of questionLineHits(s)) {
    out += s.slice(from, hit.start) + REDACTED;
    from = hit.end;
  }
  return out + s.slice(from);
}
function collectionQuote(s, at2, limit) {
  const quote = s[at2];
  let i = at2 + 1;
  for (; i < limit; i++) {
    if (quote === '"' && s[i] === "\\") i++;
    else if (s[i] === quote && quote === "'" && s[i + 1] === "'") i++;
    else if (s[i] === quote) return i + 1;
  }
  return -1;
}
function collectionProps(s, at2, limit) {
  while (at2 < limit) {
    while (at2 < limit && /\s/.test(s[at2])) at2++;
    if (s[at2] !== "&" && s[at2] !== "!") break;
    while (at2 < limit && !/[\s{}[\],]/.test(s[at2])) at2++;
  }
  return at2;
}
function collectionLeaf(s, start, end) {
  while (end > start && /\s/.test(s[end - 1])) end--;
  const quoted2 = s[start] === '"' || s[start] === "'";
  return { start: start + (quoted2 ? 1 : 0), end: end - (quoted2 ? 1 : 0), value: s.slice(start + (quoted2 ? 1 : 0), end - (quoted2 ? 1 : 0)) };
}
function flowCollection(s, start, limit = s.length) {
  if (s.startsWith(REDACTED, start)) return { end: start + REDACTED.length, leaves: [], complete: true };
  const leaves = [], stack = [];
  let at2 = start, valid = true;
  const push = () => {
    if (stack.length >= 128) {
      valid = false;
      return;
    }
    stack.push({ map: s[at2] === "{", state: s[at2] === "{" ? "key" : "value" });
    at2++;
  };
  push();
  while (valid && stack.length && at2 < limit) {
    while (at2 < limit && /\s/.test(s[at2])) at2++;
    const frame = stack[stack.length - 1], char = s[at2];
    if (char === (frame.map ? "}" : "]") && (frame.state === "comma" || frame.state === "key" || !frame.map && frame.state === "value")) {
      at2++;
      stack.pop();
      continue;
    }
    if (frame.state === "comma") {
      if (char !== ",") {
        valid = false;
        break;
      }
      frame.state = frame.map ? "key" : "value";
      at2++;
      continue;
    }
    if (frame.state === "key") {
      if (char === '"' || char === "'") at2 = collectionQuote(s, at2, limit);
      else {
        const from2 = at2;
        while (at2 < limit && !/[:{},[\]\r\n]/.test(s[at2])) at2++;
        if (!s.slice(from2, at2).trim()) {
          valid = false;
          break;
        }
      }
      if (at2 < 0) {
        valid = false;
        break;
      }
      while (at2 < limit && /\s/.test(s[at2])) at2++;
      if (s[at2] !== ":") {
        valid = false;
        break;
      }
      at2++;
      frame.state = "value";
      continue;
    }
    at2 = collectionProps(s, at2, limit);
    if (s.startsWith(REDACTED, at2)) {
      at2 += REDACTED.length;
      frame.state = "comma";
      continue;
    }
    if (s[at2] === "{" || s[at2] === "[") {
      frame.state = "comma";
      push();
      continue;
    }
    const from = at2;
    if (s[at2] === '"' || s[at2] === "'") at2 = collectionQuote(s, at2, limit);
    else while (at2 < limit && !/[,}\]\r\n]/.test(s[at2])) at2++;
    if (at2 < 0 || at2 === from || !s.slice(from, at2).trim()) {
      valid = false;
      break;
    }
    leaves.push(collectionLeaf(s, from, at2));
    frame.state = "comma";
  }
  if (valid && !stack.length) return { end: at2, leaves, complete: true };
  let depth = 0;
  for (at2 = start; at2 < limit; at2++) {
    if (s[at2] === '"' || s[at2] === "'") {
      const end = collectionQuote(s, at2, limit);
      if (end < 0) {
        at2 = limit;
        break;
      }
      at2 = end - 1;
    } else if (s[at2] === "{" || s[at2] === "[") depth++;
    else if ((s[at2] === "}" || s[at2] === "]") && --depth === 0) {
      at2++;
      break;
    }
  }
  return { end: at2, leaves: [], complete: false };
}
function collectionBoundary(s, parsed, inFlow, limit = s.length) {
  let at2 = parsed.end;
  while (at2 < limit && (s[at2] === " " || s[at2] === "	")) at2++;
  if (at2 >= limit || /[\r\n#]/.test(s[at2]) || inFlow && /[,}\]]/.test(s[at2])) return parsed;
  while (at2 < limit && s[at2] !== "\r" && s[at2] !== "\n") at2++;
  return { end: at2, leaves: [], complete: false };
}
function blockCollection(s, lines, first, parentIndent, open) {
  let last = first;
  while (last < lines.length && (!lines[last].content || lines[last].content.startsWith("#") || lines[last].indent > parentIndent)) last++;
  const end = last < lines.length ? lines[last].start : s.length;
  const leaves = [];
  let valid = !(open && last === lines.length), pending = -1;
  for (let n = first; n < last; n++) {
    const line2 = lines[n];
    if (!line2.content || line2.content.startsWith("#")) continue;
    const childValue = pending >= 0 && line2.indent > pending;
    if (pending >= 0 && !childValue) valid = false;
    pending = -1;
    let at2 = line2.start + line2.indent;
    const sequence = /^-(?:[ \t]+|$)/.exec(s.slice(at2, line2.end));
    if (sequence) at2 += sequence[0].length;
    const keyStart = at2;
    let keyEnd = at2;
    if (s[at2] === '"' || s[at2] === "'") keyEnd = collectionQuote(s, at2, line2.end);
    else while (keyEnd < line2.end && s[keyEnd] !== ":") keyEnd++;
    let colon = keyEnd;
    while (colon >= 0 && colon < line2.end && /[ \t]/.test(s[colon])) colon++;
    const member = keyEnd > keyStart && s[colon] === ":" && (colon + 1 === line2.end || /[ \t]/.test(s[colon + 1]));
    if (member) at2 = colon + 1;
    else if (!sequence && !childValue) {
      valid = false;
      continue;
    }
    at2 = collectionProps(s, at2, line2.end);
    if (at2 >= line2.end || s[at2] === "#") {
      pending = line2.indent;
      continue;
    }
    if (s[at2] === "{" || s[at2] === "[") {
      const flow = collectionBoundary(s, flowCollection(s, at2, end), false, end);
      valid &&= flow.complete;
      for (const leaf of flow.leaves) leaves.push(leaf);
      while (n + 1 < last && lines[n + 1].start < flow.end) n++;
      continue;
    }
    let valueEnd = line2.end;
    if (s[at2] === '"' || s[at2] === "'") {
      valueEnd = collectionQuote(s, at2, line2.end);
      if (valueEnd < 0 || !/^[ \t]*(?:#.*)?$/.test(s.slice(valueEnd, line2.end))) {
        valid = false;
        continue;
      }
    } else {
      const comment = /[ \t]+#/.exec(s.slice(at2, line2.end));
      if (comment) valueEnd = at2 + comment.index;
      if (/^[|>]/.test(s[at2])) {
        valid = false;
        continue;
      }
    }
    leaves.push(collectionLeaf(s, at2, valueEnd));
  }
  if (pending >= 0) valid = false;
  return { end, leaves: valid ? leaves : [], complete: valid };
}
function credentialCollections(s, open) {
  if (!/[{[]|[\r\n][ \t]+(?:-|["'A-Za-z_][^\r\n]*:)/.test(s)) return [];
  const lines = [];
  const readLines = () => {
    for (const m of s.matchAll(/[^\r\n]*(?:\r\n|\r|\n|$)/g)) {
      if (!m[0]) continue;
      const text = m[0].replace(/[\r\n]+$/, ""), indent = /^[ \t]*/.exec(text)[0].length;
      lines.push({ start: m.index, end: m.index + text.length, indent, content: text.slice(indent) });
    }
  };
  const keys = /(^|[\r\n{[,])([ \t]*(?:-[ \t]+)*(?:[&!][^\s"'`,[\]{}]*[ \t]+){0,2})(?:\?([ \t]+[^\r\n]*)|((?:"(?:[^"\\\r\n]|\\[^\r\n])*"|'(?:[^'\r\n]|'')*'|[A-Za-z_](?:[A-Za-z0-9_-]|[ \t]+(?=[A-Za-z0-9_-]))*))[ \t]*:[ \t]*)/g;
  const regions = [];
  let lineIndex = 0;
  for (let m = keys.exec(s); m; m = keys.exec(s)) {
    const explicit = m[3] !== void 0;
    const name = explicit ? m[3].trimStart() : m[4];
    if (!credentialName(explicit ? explicitKeyName(name) : name) && !(explicit && credentialName(name.replace(/(?:^|[ \t])#.*$/, "")))) continue;
    const start = m.index + m[1].length;
    const char = s[keys.lastIndex];
    if (!explicit && (char === "{" || char === "[")) {
      const parsed2 = collectionBoundary(s, flowCollection(s, keys.lastIndex), /^[{[,]$/.test(m[1]));
      regions.push({ start, valueStart: keys.lastIndex, ...parsed2 });
      keys.lastIndex = Math.max(keys.lastIndex, parsed2.end);
      continue;
    }
    if (!explicit && char && !/[&!#\r\n]/.test(char)) continue;
    if (!lines.length) readLines();
    while (lineIndex + 1 < lines.length && lines[lineIndex + 1].start <= start) lineIndex++;
    const line2 = lines[lineIndex];
    let at2 = explicit ? line2.end : keys.lastIndex;
    at2 = collectionProps(s, at2, line2.end);
    let parsed;
    if (s[at2] === "{" || s[at2] === "[") parsed = collectionBoundary(s, flowCollection(s, at2), /^[{[,]$/.test(m[1]));
    else if (at2 >= line2.end || s[at2] === "#") {
      let first = lineIndex + 1;
      while (first < lines.length && (!lines[first].content || lines[first].content.startsWith("#"))) first++;
      if (explicit && lines[first]?.content.startsWith(":")) {
        const colonLine = lines[first];
        at2 = collectionProps(s, colonLine.start + colonLine.indent + 1, colonLine.end);
        if (s[at2] === "{" || s[at2] === "[") parsed = collectionBoundary(s, flowCollection(s, at2), /^[{[,]$/.test(m[1]));
        else if (at2 >= colonLine.end || s[at2] === "#") first++;
        else continue;
      }
      if (!parsed) {
        const child = lines[first];
        if (!child || child.indent <= line2.indent || !/^(?:-(?:[ \t]+|$)|(?:"(?:[^"\\]|\\.)*"|'(?:[^']|'')*'|[^:#]+):(?:[ \t]+|$))/.test(child.content)) continue;
        at2 = child.start + child.indent;
        parsed = blockCollection(s, lines, first, line2.indent, open);
      }
    }
    if (!parsed) continue;
    regions.push({ start, valueStart: at2, ...parsed });
    keys.lastIndex = Math.max(keys.lastIndex, parsed.end);
  }
  return regions;
}
function redactCollectionSpan(s) {
  for (const [re, fn, gate] of CONTEXT_FREE_TEXT) if (!gate || gate.test(s)) s = s.replace(re, fn);
  return s;
}
function collectionText(s, region) {
  const kept = redactCollectionSpan;
  if (!region.complete) {
    const ending = s.slice(region.valueStart, region.end).match(/(?:\r\n|\r|\n)$/)?.[0] || "";
    return kept(s.slice(region.start, region.valueStart)) + REDACTED + ending;
  }
  let out = "", from = region.start;
  for (const leaf of region.leaves) {
    out += kept(s.slice(from, leaf.start)) + REDACTED;
    from = leaf.end;
  }
  return out + kept(s.slice(from, region.end));
}
function redactText(s, open = false) {
  const text = redactQuestionLines(nameText(s)), regions = credentialCollections(text, open);
  if (regions.length) {
    let out = "", from = 0;
    for (const region of regions) {
      out += redactScalarText(text.slice(from, region.start), open) + collectionText(text, region);
      from = region.end;
    }
    return out + redactScalarText(text.slice(from), open);
  }
  return redactScalarText(text, open);
}
function redactScalarText(s, open) {
  const was = OPEN_END;
  OPEN_END = open;
  try {
    let out = redactMalformedExplicitKeys(s);
    for (const [re, fn, gate] of SECRET_TEXT) if (!gate || gate.test(out)) out = typeof re === "function" ? re(out) : out.replace(re, fn);
    return out;
  } finally {
    OPEN_END = was;
  }
}
var SECRET_VALUES = [
  /\b(?:Bearer|Basic)\s+([A-Za-z0-9._~+/=-]+)/g,
  /\b(?:bearer|basic)\s+((?=[A-Za-z0-9._~+/=-]*[0-9])[A-Za-z0-9._~+/=-]{16,})(?=[^A-Za-z0-9._~+/=-])/gi,
  // a whole, closed token-shaped word only
  /\b(AIza[0-9A-Za-z_-]{20,})/g,
  // A padded line's value (#406 F-B): its head is gone, so its name cannot be read (a child key
  // arrives as "pass" and "word:"), and the value after the pad's first colon is remembered
  // fail-closed, once it has ended, so a later bare occurrence is masked too. The line itself is
  // hidden whole by SECRET_TEXT; a quoted value there is not remembered, only hidden.
  [/(?:^|[^ \t])[ \t]{4096,}(?=[^ \t])[^\n]*?[:=][ \t]*([^\s"',}\r\n]+)/g, /(?<![ \t])[ \t]{4096,}/, "ended"],
  /(?:(?<![A-Za-z0-9_-])|(?<=\\[nrt]))(sk-(?=[A-Za-z0-9_-]*[A-Z])(?=[A-Za-z0-9_-]*[a-z])(?=[A-Za-z0-9_-]*[0-9])[A-Za-z0-9_-]{20,})(?=[^A-Za-z0-9_-])/g,
  // a whole, CLOSED sk- key only: a run still open at the end of the text is never remembered, so a key streamed in parts cannot fill SECRETS_KEPT with its prefixes
  [/\b[A-Z0-9_]+=(?<=(?:TOKEN|SECRET|PASSWORD|API_KEY|APIKEY)[A-Z0-9_]*=)("(?:[^"\\]|\\[\s\S]|\\$)*(?:"|$)|'(?:[^'\\]|\\[\s\S]|\\$)*(?:'|$)|`(?:[^`\\]|\\[\s\S]|\\$)*(?:`|$)|\S+)/g, /=/],
  [/(?=[A-Za-z0-9"'])(?:(?<![A-Za-z0-9_-])|(?<=(?<![A-Za-z0-9_-])-{1,2})|(?<=\\[nrt]))(?:(?:(?<!\\)"(?=[^"\r\n]*?(?<![A-Za-z0-9_-])(?:[A-Za-z0-9]+[_-])*(?:passphrase|passw(?:or)?d|pass|secret(?:[_-](?:access[_-])?key)?|token|api[_-]?key|private[_-]?key|authorization)(?![A-Za-z0-9_-]))[^"\r\n]*"|(?<!\\)'(?=[^'\r\n]*?(?<![A-Za-z0-9_-])(?:[A-Za-z0-9]+[_-])*(?:passphrase|passw(?:or)?d|pass|secret(?:[_-](?:access[_-])?key)?|token|api[_-]?key|private[_-]?key|authorization)(?![A-Za-z0-9_-]))[^'\r\n]*')|(?:[A-Za-z0-9]+[_-])*(?:passphrase|passw(?:or)?d|pass|secret(?:[_-](?:access[_-])?key)?|token|api[_-]?key|private[_-]?key|authorization))(?!(?<=(?:^|[\r\n])[ \t]{0,160}(?:-[ \t]+)?\?[ \t](?:[&!][^\s"'`]{0,80}[ \t]{1,40}){0,2}[ \t]{0,40}"[^"\r\n]{0,240})(?=[^"\r\n]{0,240}"|(?![^"\r\n]*:[ \t])[^"\r\n]*[\r\n]))(?!(?<=(?:^|[\r\n])[ \t]{0,160}(?:-[ \t]+)?\?[ \t](?:[&!][^\s"'`]{0,80}[ \t]{1,40}){0,2}[ \t]{0,40}'[^'\r\n]{0,240})(?=[^'\r\n]{0,240}'|(?![^'\r\n]*:[ \t])[^'\r\n]*[\r\n]))(?!(?=:(?![ \t\r\n])(?:(?!:[ \t])[^ \t"'#\r\n]){0,240}[ \t]*(?:#[^\r\n]*)?(?=[\r\n])(?:\r?\n|\r(?!\n))(?:[ \t]*(?:#[^\r\n]*)?(?:\r?\n|\r(?!\n)))*[ \t]*:)(?<=(?:^|[\r\n])[ \t]{0,160}(?:-[ \t]+)?\?[ \t](?:[&!][^\s"'`]{0,80}[ \t]{1,40}){0,2}[A-Za-z0-9_-]{1,240}))(?:["']?\s*=|\s*:(?!(?:[ \t]+[&!][^\s"'`]*){0,2}(?:[ \t]+#[^\r\n]*)?[ \t]*(?:[\r\n]|$))|["']\s*:(?!(?=[ \t]+[&!#])(?:[ \t]+[&!][^\s"'`]*){0,2}(?:[ \t]+#[^\r\n]*)?[ \t]*(?:[\r\n]|$)))\s*(?!(?:[&!][^\s"'`]*[ \t]+){3})(?!(?:[&!][^\s"'`]*[ \t]+)*[>|][-+0-9]*(?:[ \t]*#[^\r\n]*)?[ \t]*(?:[\r\n]|$))(?:(?<=:[ \t]*)(?:[&!][^\s"'`]*[ \t]+){1,2})?(?:"((?:[^"\\]|\\[\s\S]|\\$)+)|'((?:[^'\\]|\\[\s\S]|\\$)+)|`((?:[^`\\]|\\[\s\S]|\\$)+)|(?:Bearer|Basic)\s+([A-Za-z0-9._~+/=-]+)|(?!Bearer\b|Basic\b|\[redacted\]|[&!])([^\s"',}]+))/gi, /[:=]/],
  [/(?=[A-Za-z0-9"'])(?:(?<![A-Za-z0-9_-])|(?<=(?<![A-Za-z0-9_-])-{1,2})|(?<=\\[nrt]))(?:(?:(?<!\\)"(?=[^"\r\n]*?(?<![A-Za-z0-9_-])(?:[A-Za-z][a-z0-9]*(?![a-z0-9])(?:[A-Z][a-z0-9]*(?![a-z0-9]))*?(?:Token|Secret(?:(?:Access)?Key)?|Passw(?:or)?d|Passphrase|Pass|ApiKey|PrivateKey|Authorization)|(?:api|private)Key)(?![A-Za-z0-9_-]))[^"\r\n]*"|(?<!\\)'(?=[^'\r\n]*?(?<![A-Za-z0-9_-])(?:[A-Za-z][a-z0-9]*(?![a-z0-9])(?:[A-Z][a-z0-9]*(?![a-z0-9]))*?(?:Token|Secret(?:(?:Access)?Key)?|Passw(?:or)?d|Passphrase|Pass|ApiKey|PrivateKey|Authorization)|(?:api|private)Key)(?![A-Za-z0-9_-]))[^'\r\n]*')|(?:[A-Za-z][a-z0-9]*(?![a-z0-9])(?:[A-Z][a-z0-9]*(?![a-z0-9]))*?(?:Token|Secret(?:(?:Access)?Key)?|Passw(?:or)?d|Passphrase|Pass|ApiKey|PrivateKey|Authorization)|(?:api|private)Key))(?!(?<=(?:^|[\r\n])[ \t]{0,160}(?:-[ \t]+)?\?[ \t](?:[&!][^\s"'`]{0,80}[ \t]{1,40}){0,2}[ \t]{0,40}"[^"\r\n]{0,240})(?=[^"\r\n]{0,240}"|(?![^"\r\n]*:[ \t])[^"\r\n]*[\r\n]))(?!(?<=(?:^|[\r\n])[ \t]{0,160}(?:-[ \t]+)?\?[ \t](?:[&!][^\s"'`]{0,80}[ \t]{1,40}){0,2}[ \t]{0,40}'[^'\r\n]{0,240})(?=[^'\r\n]{0,240}'|(?![^'\r\n]*:[ \t])[^'\r\n]*[\r\n]))(?!(?=:(?![ \t\r\n])(?:(?!:[ \t])[^ \t"'#\r\n]){0,240}[ \t]*(?:#[^\r\n]*)?(?=[\r\n])(?:\r?\n|\r(?!\n))(?:[ \t]*(?:#[^\r\n]*)?(?:\r?\n|\r(?!\n)))*[ \t]*:)(?<=(?:^|[\r\n])[ \t]{0,160}(?:-[ \t]+)?\?[ \t](?:[&!][^\s"'`]{0,80}[ \t]{1,40}){0,2}[A-Za-z0-9_-]{1,240}))(?:["']?\s*=|\s*:(?!(?:[ \t]+[&!][^\s"'`]*){0,2}(?:[ \t]+#[^\r\n]*)?[ \t]*(?:[\r\n]|$))|["']\s*:(?!(?=[ \t]+[&!#])(?:[ \t]+[&!][^\s"'`]*){0,2}(?:[ \t]+#[^\r\n]*)?[ \t]*(?:[\r\n]|$)))\s*(?!(?:[&!][^\s"'`]*[ \t]+){3})(?!(?:[&!][^\s"'`]*[ \t]+)*[>|][-+0-9]*(?:[ \t]*#[^\r\n]*)?[ \t]*(?:[\r\n]|$))(?:(?<=:[ \t]*)(?:[&!][^\s"'`]*[ \t]+){1,2})?(?:"((?:[^"\\]|\\[\s\S]|\\$)+)|'((?:[^'\\]|\\[\s\S]|\\$)+)|`((?:[^`\\]|\\[\s\S]|\\$)+)|(?:Bearer|bearer|BEARER|Basic|basic|BASIC)\s+([A-Za-z0-9._~+/=-]+)|(?!(?:Bearer|bearer|BEARER|Basic|basic|BASIC)\b|\[redacted\]|[&!])([^\s"',}]+))/g, /Token|Secret|Pass|Key|Authorization/],
  // The explicit key's gap form, as the text rules read it (#500): its `? name` line, the
  // trailing comment and gap lines, then a `:` at the start of its own line. It runs after the
  // two entries above, so a credential-shaped value in the comment is already one of their own
  // (and is remembered), and a comment's text is never the value remembered here: each comment
  // run ends at its own line end, so it matches whole.
  [/(?=[A-Za-z0-9"'])(?:(?<![A-Za-z0-9_-])|(?<=(?<![A-Za-z0-9_-])-{1,2})|(?<=\\[nrt]))(?:(?:(?<!\\)"(?=[^"\r\n]*?(?<![A-Za-z0-9_-])(?:[A-Za-z0-9]+[_-])*(?:passphrase|passw(?:or)?d|pass|secret(?:[_-](?:access[_-])?key)?|token|api[_-]?key|private[_-]?key|authorization)(?![A-Za-z0-9_-]))[^"\r\n]*"|(?<!\\)'(?=[^'\r\n]*?(?<![A-Za-z0-9_-])(?:[A-Za-z0-9]+[_-])*(?:passphrase|passw(?:or)?d|pass|secret(?:[_-](?:access[_-])?key)?|token|api[_-]?key|private[_-]?key|authorization)(?![A-Za-z0-9_-]))[^'\r\n]*')|(?:[A-Za-z0-9]+[_-])*(?:passphrase|passw(?:or)?d|pass|secret(?:[_-](?:access[_-])?key)?|token|api[_-]?key|private[_-]?key|authorization)(?:(?!:[ \t])[^ \t"'#\r\n]){0,16}|(?<=(?:^|[\r\n])[ \t]{0,256}(?:-[ \t]+)?\?[ \t](?:[&!][^\s"'`]{0,80}[ \t]{1,40}){0,2}[ \t]{0,256})(?:[A-Za-z0-9]+[_-])*(?:passphrase|passw(?:or)?d|pass|secret(?:[_-](?:access[_-])?key)?|token|api[_-]?key|private[_-]?key|authorization)(?:(?!:[ \t])[^ \t"'#\r\n])*|(?:"[^"\r\n]{241,}|'[^'\r\n]{241,}|"[^"\r\n]{0,}(?=[ \t]{0,64}(?:#[^\r\n]*)?[\r\n])|'[^'\r\n]{0,}(?=[ \t]{0,64}(?:#[^\r\n]*)?[\r\n])))(?:["']?[ \t]*(?:#[^\r\n]*)?(?=[\r\n])(?<=(?:^|[\r\n])[ \t]*(?:-[ \t]+)?\?[ \t][^\r\n]*)(?:\r?\n|\r(?!\n))(?:[ \t]*(?:#[^\r\n]*)?(?:\r?\n|\r(?!\n)))*[ \t]*:(?!(?:[ \t]+[&!][^\s"'`]*){0,2}(?:[ \t]+#[^\r\n]*)?[ \t]*(?:[\r\n]|$)))[ \t]*(?!(?:[&!][^\s"'`]*[ \t]+){3})(?!(?:[&!][^\s"'`]*[ \t]+)*[>|][-+0-9]*(?:[ \t]*#[^\r\n]*)?[ \t]*(?:[\r\n]|$))(?:(?<=:[ \t]*)(?:[&!][^\s"'`]*[ \t]+){1,2})?(?:"((?:[^"\\]|\\[\s\S]|\\$)+)|'((?:[^'\\]|\\[\s\S]|\\$)+)|`((?:[^`\\]|\\[\s\S]|\\$)+)|(?:Bearer|Basic)\s+([A-Za-z0-9._~+/=-]+)|(?!Bearer\b|Basic\b|\[redacted\]|[&!])([^\s"',}]+))/gi, /[:=]/],
  [/(?=[A-Za-z0-9"'])(?:(?<![A-Za-z0-9_-])|(?<=(?<![A-Za-z0-9_-])-{1,2})|(?<=\\[nrt]))(?:(?:(?<!\\)"(?=[^"\r\n]*?(?<![A-Za-z0-9_-])(?:[A-Za-z][a-z0-9]*(?![a-z0-9])(?:[A-Z][a-z0-9]*(?![a-z0-9]))*?(?:Token|Secret(?:(?:Access)?Key)?|Passw(?:or)?d|Passphrase|Pass|ApiKey|PrivateKey|Authorization)|(?:api|private)Key)(?![A-Za-z0-9_-]))[^"\r\n]*"|(?<!\\)'(?=[^'\r\n]*?(?<![A-Za-z0-9_-])(?:[A-Za-z][a-z0-9]*(?![a-z0-9])(?:[A-Z][a-z0-9]*(?![a-z0-9]))*?(?:Token|Secret(?:(?:Access)?Key)?|Passw(?:or)?d|Passphrase|Pass|ApiKey|PrivateKey|Authorization)|(?:api|private)Key)(?![A-Za-z0-9_-]))[^'\r\n]*')|(?:[A-Za-z][a-z0-9]*(?![a-z0-9])(?:[A-Z][a-z0-9]*(?![a-z0-9]))*?(?:Token|Secret(?:(?:Access)?Key)?|Passw(?:or)?d|Passphrase|Pass|ApiKey|PrivateKey|Authorization)|(?:api|private)Key)(?:(?!:[ \t])[^ \t"'#\r\n]){0,16}|(?<=(?:^|[\r\n])[ \t]{0,256}(?:-[ \t]+)?\?[ \t](?:[&!][^\s"'`]{0,80}[ \t]{1,40}){0,2}[ \t]{0,256})(?:[A-Za-z][a-z0-9]*(?![a-z0-9])(?:[A-Z][a-z0-9]*(?![a-z0-9]))*?(?:Token|Secret(?:(?:Access)?Key)?|Passw(?:or)?d|Passphrase|Pass|ApiKey|PrivateKey|Authorization)|(?:api|private)Key)(?:(?!:[ \t])[^ \t"'#\r\n])*|(?:"[^"\r\n]{241,}|'[^'\r\n]{241,}|"[^"\r\n]{0,}(?=[ \t]{0,64}(?:#[^\r\n]*)?[\r\n])|'[^'\r\n]{0,}(?=[ \t]{0,64}(?:#[^\r\n]*)?[\r\n])))(?:["']?[ \t]*(?:#[^\r\n]*)?(?=[\r\n])(?<=(?:^|[\r\n])[ \t]*(?:-[ \t]+)?\?[ \t][^\r\n]*)(?:\r?\n|\r(?!\n))(?:[ \t]*(?:#[^\r\n]*)?(?:\r?\n|\r(?!\n)))*[ \t]*:(?!(?:[ \t]+[&!][^\s"'`]*){0,2}(?:[ \t]+#[^\r\n]*)?[ \t]*(?:[\r\n]|$)))[ \t]*(?!(?:[&!][^\s"'`]*[ \t]+){3})(?!(?:[&!][^\s"'`]*[ \t]+)*[>|][-+0-9]*(?:[ \t]*#[^\r\n]*)?[ \t]*(?:[\r\n]|$))(?:(?<=:[ \t]*)(?:[&!][^\s"'`]*[ \t]+){1,2})?(?:"((?:[^"\\]|\\[\s\S]|\\$)+)|'((?:[^'\\]|\\[\s\S]|\\$)+)|`((?:[^`\\]|\\[\s\S]|\\$)+)|(?:Bearer|bearer|BEARER|Basic|basic|BASIC)\s+([A-Za-z0-9._~+/=-]+)|(?!(?:Bearer|bearer|BEARER|Basic|basic|BASIC)\b|\[redacted\]|[&!])([^\s"',}]+))/g, /Token|Secret|Pass|Key|Authorization/],
  [/(?:^|(?:\r?\n|\r(?!\n)))(?=[^\r\n]*:(?:[ \t]+[&!][^\s"'`]*){0,2}(?:[ \t]+#[^\r\n]*)?[ \t]*(?:[\r\n]|$)|[ \t]*(?:-[ \t]+)?\?[ \t][^\r\n]*(?:(?:\r?\n|\r(?!\n))[ \t]*(?:#[^\r\n]*)?)*(?:\r?\n|\r(?!\n))[ \t]*:(?:[ \t]+[&!][^\s"'`]*){0,2}(?:[ \t]+#[^\r\n]*)?[ \t]*(?:[\r\n]|$))(?=([ \t]*))\1[^\r\n#]*?(?=[A-Za-z0-9"'])(?:(?<![A-Za-z0-9_-])|(?<=(?<![A-Za-z0-9_-])-{1,2})|(?<=\\[nrt]))(?:(?:(?<!\\)"(?=[^"\r\n]*?(?<![A-Za-z0-9_-])(?:[A-Za-z0-9]+[_-])*(?:passphrase|passw(?:or)?d|pass|secret(?:[_-](?:access[_-])?key)?|token|api[_-]?key|private[_-]?key|authorization)(?![A-Za-z0-9_-]))[^"\r\n]*"|(?<!\\)'(?=[^'\r\n]*?(?<![A-Za-z0-9_-])(?:[A-Za-z0-9]+[_-])*(?:passphrase|passw(?:or)?d|pass|secret(?:[_-](?:access[_-])?key)?|token|api[_-]?key|private[_-]?key|authorization)(?![A-Za-z0-9_-]))[^'\r\n]*')|(?:[A-Za-z0-9]+[_-])*(?:passphrase|passw(?:or)?d|pass|secret(?:[_-](?:access[_-])?key)?|token|api[_-]?key|private[_-]?key|authorization))(?:["']?[ \t]*:|["']?[ \t]*(?:#[^\r\n]*)?(?=[\r\n])(?<=(?:^|[\r\n])[ \t]*(?:-[ \t]+)?\?[ \t][^\r\n]*)(?:(?:\r?\n|\r(?!\n))[ \t]*(?:#[^\r\n]*)?)*(?:\r?\n|\r(?!\n))\1[ \t]*:)(?:[ \t]+[&!][^\s"'`]*){0,2}(?:[ \t]+#[^\r\n]*)?[ \t]*(?:(?:\r?\n|\r(?!\n))(?:[ \t]*(?:#[^\r\n]*)?|\1[ \t]+[&!][^\s"'`]*(?:[ \t]+[&!][^\s"'`]*)?(?:[ \t]+#[^\r\n]*)?[ \t]*)(?=[\r\n]|$))*(?:\r?\n|\r(?!\n))\1[ \t]+(?:[&!][^\s"'`]*[ \t]+){0,2}(?![ \t&!#\r\n]|[>|][-+0-9]*(?:[ \t]*#[^\r\n]*)?[ \t]*(?=[\r\n]|$)|(?:"[^"\r\n]*"|'[^'\r\n]*'|(?:[^\r\n: \t]|[ \t]+(?=[^\r\n: \t#]))+)[ \t]*:(?:[ \t]|(?=[\r\n]|$)))(?:-[ \t]+(?=[^\s#]))?(?:"((?:[^"\\\r\n]|\\[^\r\n])+)"(?=[\s,}])|'((?:[^'\\\r\n]|\\[^\r\n])+)'(?=[\s,}])|`((?:[^`\\\r\n]|\\[^\r\n])+)`(?=[\s,}])|(?:Bearer|Basic)[ \t]+([A-Za-z0-9._~+/=-]+)(?=[^A-Za-z0-9._~+/=-])|(?!(?:Bearer|Basic)\b|\[redacted\])([^\s"',}]+)(?=[\s"',}]))(?=[^\r\n]*[\r\n])/gi, /:[ \t]*(?:[&!#][^\r\n]*)?(?:[\r\n]|$)/],
  [/(?:^|(?:\r?\n|\r(?!\n)))(?=[^\r\n]*:(?:[ \t]+[&!][^\s"'`]*){0,2}(?:[ \t]+#[^\r\n]*)?[ \t]*(?:[\r\n]|$)|[ \t]*(?:-[ \t]+)?\?[ \t][^\r\n]*(?:(?:\r?\n|\r(?!\n))[ \t]*(?:#[^\r\n]*)?)*(?:\r?\n|\r(?!\n))[ \t]*:(?:[ \t]+[&!][^\s"'`]*){0,2}(?:[ \t]+#[^\r\n]*)?[ \t]*(?:[\r\n]|$))(?=([ \t]*))\1[^\r\n#]*?(?=[A-Za-z0-9"'])(?:(?<![A-Za-z0-9_-])|(?<=(?<![A-Za-z0-9_-])-{1,2})|(?<=\\[nrt]))(?:(?:(?<!\\)"(?=[^"\r\n]*?(?<![A-Za-z0-9_-])(?:[A-Za-z][a-z0-9]*(?![a-z0-9])(?:[A-Z][a-z0-9]*(?![a-z0-9]))*?(?:Token|Secret(?:(?:Access)?Key)?|Passw(?:or)?d|Passphrase|Pass|ApiKey|PrivateKey|Authorization)|(?:api|private)Key)(?![A-Za-z0-9_-]))[^"\r\n]*"|(?<!\\)'(?=[^'\r\n]*?(?<![A-Za-z0-9_-])(?:[A-Za-z][a-z0-9]*(?![a-z0-9])(?:[A-Z][a-z0-9]*(?![a-z0-9]))*?(?:Token|Secret(?:(?:Access)?Key)?|Passw(?:or)?d|Passphrase|Pass|ApiKey|PrivateKey|Authorization)|(?:api|private)Key)(?![A-Za-z0-9_-]))[^'\r\n]*')|(?:[A-Za-z][a-z0-9]*(?![a-z0-9])(?:[A-Z][a-z0-9]*(?![a-z0-9]))*?(?:Token|Secret(?:(?:Access)?Key)?|Passw(?:or)?d|Passphrase|Pass|ApiKey|PrivateKey|Authorization)|(?:api|private)Key))(?:["']?[ \t]*:|["']?[ \t]*(?:#[^\r\n]*)?(?=[\r\n])(?<=(?:^|[\r\n])[ \t]*(?:-[ \t]+)?\?[ \t][^\r\n]*)(?:(?:\r?\n|\r(?!\n))[ \t]*(?:#[^\r\n]*)?)*(?:\r?\n|\r(?!\n))\1[ \t]*:)(?:[ \t]+[&!][^\s"'`]*){0,2}(?:[ \t]+#[^\r\n]*)?[ \t]*(?:(?:\r?\n|\r(?!\n))(?:[ \t]*(?:#[^\r\n]*)?|\1[ \t]+[&!][^\s"'`]*(?:[ \t]+[&!][^\s"'`]*)?(?:[ \t]+#[^\r\n]*)?[ \t]*)(?=[\r\n]|$))*(?:\r?\n|\r(?!\n))\1[ \t]+(?:[&!][^\s"'`]*[ \t]+){0,2}(?![ \t&!#\r\n]|[>|][-+0-9]*(?:[ \t]*#[^\r\n]*)?[ \t]*(?=[\r\n]|$)|(?:"[^"\r\n]*"|'[^'\r\n]*'|(?:[^\r\n: \t]|[ \t]+(?=[^\r\n: \t#]))+)[ \t]*:(?:[ \t]|(?=[\r\n]|$)))(?:-[ \t]+(?=[^\s#]))?(?:"((?:[^"\\\r\n]|\\[^\r\n])+)"(?=[\s,}])|'((?:[^'\\\r\n]|\\[^\r\n])+)'(?=[\s,}])|`((?:[^`\\\r\n]|\\[^\r\n])+)`(?=[\s,}])|(?:Bearer|bearer|BEARER|Basic|basic|BASIC)[ \t]+([A-Za-z0-9._~+/=-]+)(?=[^A-Za-z0-9._~+/=-])|(?!(?:Bearer|bearer|BEARER|Basic|basic|BASIC)\b|\[redacted\])([^\s"',}]+)(?=[\s"',}]))(?=[^\r\n]*[\r\n])/g, /:[ \t]*(?:[&!#][^\r\n]*)?(?:[\r\n]|$)/],
  [/(?:^|(?:\r?\n|\r(?!\n)))(?=[ \t]*(?:-[ \t]+)?\?[ \t][^\r\n]*(?:(?:\r?\n|\r(?!\n))[ \t]*(?:#[^\r\n]*)?)*(?:\r?\n|\r(?!\n))[ \t]*:[ \t]*(?:[&!][^\s"'`]*[ \t]+){0,2}(?:[ \t]+#[^\r\n]*)?[ \t]*(?:[\r\n]|$))(?=([ \t]*))\1[^\r\n#]*?(?=[A-Za-z0-9"'])(?:(?<![A-Za-z0-9_-])|(?<=(?<![A-Za-z0-9_-])-{1,2})|(?<=\\[nrt]))(?:(?:(?<!\\)"(?=[^"\r\n]*?(?<![A-Za-z0-9_-])(?:[A-Za-z0-9]+[_-])*(?:passphrase|passw(?:or)?d|pass|secret(?:[_-](?:access[_-])?key)?|token|api[_-]?key|private[_-]?key|authorization)(?![A-Za-z0-9_-]))[^"\r\n]*"|(?<!\\)'(?=[^'\r\n]*?(?<![A-Za-z0-9_-])(?:[A-Za-z0-9]+[_-])*(?:passphrase|passw(?:or)?d|pass|secret(?:[_-](?:access[_-])?key)?|token|api[_-]?key|private[_-]?key|authorization)(?![A-Za-z0-9_-]))[^'\r\n]*')|(?:[A-Za-z0-9]+[_-])*(?:passphrase|passw(?:or)?d|pass|secret(?:[_-](?:access[_-])?key)?|token|api[_-]?key|private[_-]?key|authorization)(?:(?!:[ \t])[^ \t"'#\r\n]){0,16}|(?<=(?:^|[\r\n])[ \t]{0,256}(?:-[ \t]+)?\?[ \t](?:[&!][^\s"'`]{0,80}[ \t]{1,40}){0,2}[ \t]{0,256})(?:[A-Za-z0-9]+[_-])*(?:passphrase|passw(?:or)?d|pass|secret(?:[_-](?:access[_-])?key)?|token|api[_-]?key|private[_-]?key|authorization)(?:(?!:[ \t])[^ \t"'#\r\n])*|(?:"[^"\r\n]{241,}|'[^'\r\n]{241,}|"[^"\r\n]{0,}(?=[ \t]{0,64}(?:#[^\r\n]*)?[\r\n])|'[^'\r\n]{0,}(?=[ \t]{0,64}(?:#[^\r\n]*)?[\r\n])))(?:["']?[ \t]*(?:#[^\r\n]*)?(?=[\r\n])(?<=(?:^|[\r\n])[ \t]*(?:-[ \t]+)?\?[ \t][^\r\n]*)(?:(?:\r?\n|\r(?!\n))[ \t]*(?:#[^\r\n]*)?)*(?:\r?\n|\r(?!\n))\1[ \t]*:)(?:[ \t]+[&!][^\s"'`]*){0,2}(?:[ \t]+#[^\r\n]*)?[ \t]*(?:(?:\r?\n|\r(?!\n))(?:[ \t]*(?:#[^\r\n]*)?|\1[ \t]+[&!][^\s"'`]*(?:[ \t]+[&!][^\s"'`]*)?(?:[ \t]+#[^\r\n]*)?[ \t]*)(?=[\r\n]|$))*(?:\r?\n|\r(?!\n))\1[ \t]+(?:[&!][^\s"'`]*[ \t]+){0,2}(?![ \t&!#\r\n]|[>|][-+0-9]*(?:[ \t]*#[^\r\n]*)?[ \t]*(?=[\r\n]|$)|(?:"[^"\r\n]*"|'[^'\r\n]*'|(?:[^\r\n: \t]|[ \t]+(?=[^\r\n: \t#]))+)[ \t]*:(?:[ \t]|(?=[\r\n]|$)))(?:-[ \t]+(?=[^\s#]))?(?:"((?:[^"\\\r\n]|\\[^\r\n])+)"(?=[\s,}]|$)|'((?:[^'\\\r\n]|\\[^\r\n])+)'(?=[\s,}]|$)|`((?:[^`\\\r\n]|\\[^\r\n])+)`(?=[\s,}]|$)|(?:Bearer|Basic)[ \t]+([A-Za-z0-9._~+/=-]+)(?=[^A-Za-z0-9._~+/=-])|(?!(?:Bearer|Basic)\b|\[redacted\])([^\s"',}]+)(?=[\s"',}]|$))(?=[^\r\n]*[\r\n]|[ \t]*(?:#[^\r\n]*)?$)/gi, /\?[ \t]/, "ended"],
  [/(?:^|(?:\r?\n|\r(?!\n)))(?=[ \t]*(?:-[ \t]+)?\?[ \t][^\r\n]*(?:(?:\r?\n|\r(?!\n))[ \t]*(?:#[^\r\n]*)?)*(?:\r?\n|\r(?!\n))[ \t]*:[ \t]*(?:[&!][^\s"'`]*[ \t]+){0,2}(?:[ \t]+#[^\r\n]*)?[ \t]*(?:[\r\n]|$))(?=([ \t]*))\1[^\r\n#]*?(?=[A-Za-z0-9"'])(?:(?<![A-Za-z0-9_-])|(?<=(?<![A-Za-z0-9_-])-{1,2})|(?<=\\[nrt]))(?:(?:(?<!\\)"(?=[^"\r\n]*?(?<![A-Za-z0-9_-])(?:[A-Za-z][a-z0-9]*(?![a-z0-9])(?:[A-Z][a-z0-9]*(?![a-z0-9]))*?(?:Token|Secret(?:(?:Access)?Key)?|Passw(?:or)?d|Passphrase|Pass|ApiKey|PrivateKey|Authorization)|(?:api|private)Key)(?![A-Za-z0-9_-]))[^"\r\n]*"|(?<!\\)'(?=[^'\r\n]*?(?<![A-Za-z0-9_-])(?:[A-Za-z][a-z0-9]*(?![a-z0-9])(?:[A-Z][a-z0-9]*(?![a-z0-9]))*?(?:Token|Secret(?:(?:Access)?Key)?|Passw(?:or)?d|Passphrase|Pass|ApiKey|PrivateKey|Authorization)|(?:api|private)Key)(?![A-Za-z0-9_-]))[^'\r\n]*')|(?:[A-Za-z][a-z0-9]*(?![a-z0-9])(?:[A-Z][a-z0-9]*(?![a-z0-9]))*?(?:Token|Secret(?:(?:Access)?Key)?|Passw(?:or)?d|Passphrase|Pass|ApiKey|PrivateKey|Authorization)|(?:api|private)Key)(?:(?!:[ \t])[^ \t"'#\r\n]){0,16}|(?<=(?:^|[\r\n])[ \t]{0,256}(?:-[ \t]+)?\?[ \t](?:[&!][^\s"'`]{0,80}[ \t]{1,40}){0,2}[ \t]{0,256})(?:[A-Za-z][a-z0-9]*(?![a-z0-9])(?:[A-Z][a-z0-9]*(?![a-z0-9]))*?(?:Token|Secret(?:(?:Access)?Key)?|Passw(?:or)?d|Passphrase|Pass|ApiKey|PrivateKey|Authorization)|(?:api|private)Key)(?:(?!:[ \t])[^ \t"'#\r\n])*|(?:"[^"\r\n]{241,}|'[^'\r\n]{241,}|"[^"\r\n]{0,}(?=[ \t]{0,64}(?:#[^\r\n]*)?[\r\n])|'[^'\r\n]{0,}(?=[ \t]{0,64}(?:#[^\r\n]*)?[\r\n])))(?:["']?[ \t]*(?:#[^\r\n]*)?(?=[\r\n])(?<=(?:^|[\r\n])[ \t]*(?:-[ \t]+)?\?[ \t][^\r\n]*)(?:(?:\r?\n|\r(?!\n))[ \t]*(?:#[^\r\n]*)?)*(?:\r?\n|\r(?!\n))\1[ \t]*:)(?:[ \t]+[&!][^\s"'`]*){0,2}(?:[ \t]+#[^\r\n]*)?[ \t]*(?:(?:\r?\n|\r(?!\n))(?:[ \t]*(?:#[^\r\n]*)?|\1[ \t]+[&!][^\s"'`]*(?:[ \t]+[&!][^\s"'`]*)?(?:[ \t]+#[^\r\n]*)?[ \t]*)(?=[\r\n]|$))*(?:\r?\n|\r(?!\n))\1[ \t]+(?:[&!][^\s"'`]*[ \t]+){0,2}(?![ \t&!#\r\n]|[>|][-+0-9]*(?:[ \t]*#[^\r\n]*)?[ \t]*(?=[\r\n]|$)|(?:"[^"\r\n]*"|'[^'\r\n]*'|(?:[^\r\n: \t]|[ \t]+(?=[^\r\n: \t#]))+)[ \t]*:(?:[ \t]|(?=[\r\n]|$)))(?:-[ \t]+(?=[^\s#]))?(?:"((?:[^"\\\r\n]|\\[^\r\n])+)"(?=[\s,}]|$)|'((?:[^'\\\r\n]|\\[^\r\n])+)'(?=[\s,}]|$)|`((?:[^`\\\r\n]|\\[^\r\n])+)`(?=[\s,}]|$)|(?:Bearer|bearer|BEARER|Basic|basic|BASIC)[ \t]+([A-Za-z0-9._~+/=-]+)(?=[^A-Za-z0-9._~+/=-])|(?!(?:Bearer|bearer|BEARER|Basic|basic|BASIC)\b|\[redacted\])([^\s"',}]+)(?=[\s"',}]|$))(?=[^\r\n]*[\r\n]|[ \t]*(?:#[^\r\n]*)?$)/g, /\?[ \t]/, "ended"],
  [/(?:^|(?:\r?\n|\r(?!\n)))[ \t]*(?:-[ \t]+)?\?[ \t][^\r\n]*?(?=[A-Za-z0-9"'])(?:(?<![A-Za-z0-9_-])|(?<=(?<![A-Za-z0-9_-])-{1,2})|(?<=\\[nrt]))(?:(?:(?<!\\)"(?=[^"\r\n]*?(?<![A-Za-z0-9_-])(?:[A-Za-z0-9]+[_-])*(?:passphrase|passw(?:or)?d|pass|secret(?:[_-](?:access[_-])?key)?|token|api[_-]?key|private[_-]?key|authorization)(?![A-Za-z0-9_-]))[^"\r\n]*"|(?<!\\)'(?=[^'\r\n]*?(?<![A-Za-z0-9_-])(?:[A-Za-z0-9]+[_-])*(?:passphrase|passw(?:or)?d|pass|secret(?:[_-](?:access[_-])?key)?|token|api[_-]?key|private[_-]?key|authorization)(?![A-Za-z0-9_-]))[^'\r\n]*')|(?:[A-Za-z0-9]+[_-])*(?:passphrase|passw(?:or)?d|pass|secret(?:[_-](?:access[_-])?key)?|token|api[_-]?key|private[_-]?key|authorization)(?:(?!:[ \t])[^ \t"'#\r\n]){0,16}|(?<=(?:^|[\r\n])[ \t]{0,256}(?:-[ \t]+)?\?[ \t](?:[&!][^\s"'`]{0,80}[ \t]{1,40}){0,2}[ \t]{0,256})(?:[A-Za-z0-9]+[_-])*(?:passphrase|passw(?:or)?d|pass|secret(?:[_-](?:access[_-])?key)?|token|api[_-]?key|private[_-]?key|authorization)(?:(?!:[ \t])[^ \t"'#\r\n])*|(?:"[^"\r\n]{241,}|'[^'\r\n]{241,}|"[^"\r\n]{0,}(?=[ \t]{0,64}(?:#[^\r\n]*)?[\r\n])|'[^'\r\n]{0,}(?=[ \t]{0,64}(?:#[^\r\n]*)?[\r\n])))["']?[ \t]*(?:#[^\r\n]*)?(?:(?:\r?\n|\r(?!\n))[ \t]*(?:#[^\r\n]*)?)*(?:\r?\n|\r(?!\n))[ \t]*:[ \t]*(?:[&!][^\s"'`]*[ \t]+){0,2}[>|][-+0-9]*(?:[ \t]*#[^\r\n]*)?[ \t]*(?:\r?\n|\r(?!\n))(?:(?:[ \t]*\r?(?=[\r\n]|$))*)[ \t]+([^\s"',}\r\n]+)/gi, /\?[ \t]/, "ended"],
  [/(?:^|(?:\r?\n|\r(?!\n)))[ \t]*(?:-[ \t]+)?\?[ \t][^\r\n]*?(?=[A-Za-z0-9"'])(?:(?<![A-Za-z0-9_-])|(?<=(?<![A-Za-z0-9_-])-{1,2})|(?<=\\[nrt]))(?:(?:(?<!\\)"(?=[^"\r\n]*?(?<![A-Za-z0-9_-])(?:[A-Za-z][a-z0-9]*(?![a-z0-9])(?:[A-Z][a-z0-9]*(?![a-z0-9]))*?(?:Token|Secret(?:(?:Access)?Key)?|Passw(?:or)?d|Passphrase|Pass|ApiKey|PrivateKey|Authorization)|(?:api|private)Key)(?![A-Za-z0-9_-]))[^"\r\n]*"|(?<!\\)'(?=[^'\r\n]*?(?<![A-Za-z0-9_-])(?:[A-Za-z][a-z0-9]*(?![a-z0-9])(?:[A-Z][a-z0-9]*(?![a-z0-9]))*?(?:Token|Secret(?:(?:Access)?Key)?|Passw(?:or)?d|Passphrase|Pass|ApiKey|PrivateKey|Authorization)|(?:api|private)Key)(?![A-Za-z0-9_-]))[^'\r\n]*')|(?:[A-Za-z][a-z0-9]*(?![a-z0-9])(?:[A-Z][a-z0-9]*(?![a-z0-9]))*?(?:Token|Secret(?:(?:Access)?Key)?|Passw(?:or)?d|Passphrase|Pass|ApiKey|PrivateKey|Authorization)|(?:api|private)Key)(?:(?!:[ \t])[^ \t"'#\r\n]){0,16}|(?<=(?:^|[\r\n])[ \t]{0,256}(?:-[ \t]+)?\?[ \t](?:[&!][^\s"'`]{0,80}[ \t]{1,40}){0,2}[ \t]{0,256})(?:[A-Za-z][a-z0-9]*(?![a-z0-9])(?:[A-Z][a-z0-9]*(?![a-z0-9]))*?(?:Token|Secret(?:(?:Access)?Key)?|Passw(?:or)?d|Passphrase|Pass|ApiKey|PrivateKey|Authorization)|(?:api|private)Key)(?:(?!:[ \t])[^ \t"'#\r\n])*|(?:"[^"\r\n]{241,}|'[^'\r\n]{241,}|"[^"\r\n]{0,}(?=[ \t]{0,64}(?:#[^\r\n]*)?[\r\n])|'[^'\r\n]{0,}(?=[ \t]{0,64}(?:#[^\r\n]*)?[\r\n])))["']?[ \t]*(?:#[^\r\n]*)?(?:(?:\r?\n|\r(?!\n))[ \t]*(?:#[^\r\n]*)?)*(?:\r?\n|\r(?!\n))[ \t]*:[ \t]*(?:[&!][^\s"'`]*[ \t]+){0,2}[>|][-+0-9]*(?:[ \t]*#[^\r\n]*)?[ \t]*(?:\r?\n|\r(?!\n))(?:(?:[ \t]*\r?(?=[\r\n]|$))*)[ \t]+([^\s"',}\r\n]+)/g, /\?[ \t]/, "ended"],
  [/(?=[A-Za-z0-9])(?:(?<![A-Za-z0-9_-])|(?<=(?<![A-Za-z0-9_-])-{1,2})|(?<=\\[nrt]))(?:[A-Za-z0-9]+[_-])*(?:passphrase|passw(?:or)?d|pass|secret(?:[_-](?:access[_-])?key)?|token|api[_-]?key|private[_-]?key|authorization)\\"\s*:\s*\\"((?:[^\\"]|\\[^\\"]|\\\\(?:\\[\s\S]|\\$|[^\\]|$)|\\$)+)/gi, /\\"/],
  [/(?=[A-Za-z0-9])(?:(?<![A-Za-z0-9_-])|(?<=(?<![A-Za-z0-9_-])-{1,2})|(?<=\\[nrt]))(?:[A-Za-z][a-z0-9]*(?![a-z0-9])(?:[A-Z][a-z0-9]*(?![a-z0-9]))*?(?:Token|Secret(?:(?:Access)?Key)?|Passw(?:or)?d|Passphrase|Pass|ApiKey|PrivateKey|Authorization)|(?:api|private)Key)\\"\s*:\s*\\"((?:[^\\"]|\\[^\\"]|\\\\(?:\\[\s\S]|\\$|[^\\]|$)|\\$)+)/g, /\\"/],
  // The no-space tail is the value when no `:` line follows: remember its first token, so a
  // later bare occurrence is masked. A name line above a `:` line is S3's name tail.
  [/(^|[\r\n])((?:[ \t]*(?:-[ \t]+)?\?[ \t](?:[&!][^\s"'`]{0,80}[ \t]+){0,2})(["'])(?=(?:(?!\3)[^\r\n:])*?(?:(?<![A-Za-z0-9_-])|(?<=(?<![A-Za-z0-9_-])-{1,2})|(?<=\\[nrt]))(?:[A-Za-z0-9]+[_-])*(?:passphrase|passw(?:or)?d|pass|secret(?:[_-](?:access[_-])?key)?|token|api[_-]?key|private[_-]?key|authorization))(?:(?!\3)[^\r\n:])*:(?![ \t])(?![^"'\r\n]*(?<!\\)\3[ \t]*(?::[^\r\n]*|#[^\r\n]*)?(?=[\r\n]|$)))(?![^\r\n]*[\r\n](?:[ \t]*(?:#[^\r\n]*)?[\r\n])*[ \t]*:)(["']?([^ \t\r\n"']+(?:'+[^ \t\r\n"']+)*))/g, /:/],
  [/(^|[\r\n])((?:[ \t]*(?:-[ \t]+)?\?[ \t](?:[&!][^\s"'`]{0,80}[ \t]+){0,2})(["'])(?=(?:(?!\3)[^\r\n:])*?(?:(?<![A-Za-z0-9_-])|(?<=(?<![A-Za-z0-9_-])-{1,2})|(?<=\\[nrt]))(?:[A-Za-z][a-z0-9]*(?![a-z0-9])(?:[A-Z][a-z0-9]*(?![a-z0-9]))*?(?:Token|Secret(?:(?:Access)?Key)?|Passw(?:or)?d|Passphrase|Pass|ApiKey|PrivateKey|Authorization)|(?:api|private)Key))(?:(?!\3)[^\r\n:])*:(?![ \t])(?![^"'\r\n]*(?<!\\)\3[ \t]*(?::[^\r\n]*|#[^\r\n]*)?(?=[\r\n]|$)))(?![^\r\n]*[\r\n](?:[ \t]*(?:#[^\r\n]*)?[\r\n])*[ \t]*:)(["']?([^ \t\r\n"']+(?:'+[^ \t\r\n"']+)*))/g, /:/]
];
var EXPLICIT_KEY = /(?:^|[\r\n])[ \t]*(?:-[ \t]+)*\?[ \t]/;
var ANY_EXPLICIT_KEY = /\?[ \t]/;
var GUARD_START = "(?!(?<=(?:^|[\\r\\n])[ \\t]{0,160}";
var KEY_TAIL_START = String.raw`|(?<=(?:^|[\r\n])[ \t]{0,256}`;
var QUOTE_TAIL = String.raw`|(?:"[^"\r\n]{241,}|'[^'\r\n]{241,}` + String.raw`|"[^"\r\n]{0,}(?=[ \t]{0,64}(?:#[^\r\n]*)?[\r\n])` + String.raw`|'[^'\r\n]{0,}(?=[ \t]{0,64}(?:#[^\r\n]*)?[\r\n]))`;
function withoutGuard(source) {
  let out = source;
  for (let at2 = out.indexOf(GUARD_START); at2 >= 0; at2 = out.indexOf(GUARD_START)) {
    let depth = 0;
    let end = at2;
    for (; end < out.length; end++) {
      if (out[end] === "\\") {
        end++;
        continue;
      }
      if (out[end] === "(") depth++;
      else if (out[end] === ")" && --depth === 0) {
        end++;
        break;
      }
    }
    out = out.slice(0, at2) + out.slice(end);
  }
  for (let at2 = out.indexOf(KEY_TAIL_START); at2 >= 0; at2 = out.indexOf(KEY_TAIL_START)) {
    const next = out.indexOf(QUOTE_TAIL, at2);
    if (next < 0) break;
    out = out.slice(0, at2) + out.slice(next);
  }
  return out.split(QUOTE_TAIL).join("");
}
function nameRule(pattern, replace) {
  const plain = new RegExp(withoutGuard(pattern.source), pattern.flags);
  return (text) => EXPLICIT_KEY.test(text) ? text.replace(pattern, replace) : text.replace(plain, replace);
}
for (const rule of SECRET_TEXT) {
  if (typeof rule[0] !== "function" && (rule[0].source.includes(GUARD_START) || rule[0].source.includes(QUOTE_TAIL))) {
    rule[0] = nameRule(rule[0], rule[1]);
    rule[1] = null;
  }
}
for (let i = 0; i < SECRET_VALUES.length; i++) {
  const entry = SECRET_VALUES[i];
  if (!Array.isArray(entry) || !(entry[0].source.includes(GUARD_START) || entry[0].source.includes(QUOTE_TAIL))) continue;
  const gate = entry[1];
  if (gate instanceof RegExp && gate.source === ANY_EXPLICIT_KEY.source) continue;
  const live = (t) => !gate || gate.test(t);
  const plainGate = { test: (t) => live(t) && !ANY_EXPLICIT_KEY.test(t) };
  const guardedGate = { test: (t) => live(t) && ANY_EXPLICIT_KEY.test(t) };
  const plain = new RegExp(withoutGuard(entry[0].source), entry[0].flags);
  SECRET_VALUES.splice(i, 0, [plain, plainGate, ...entry.slice(2)]);
  entry[1] = guardedGate;
  i++;
}

// src/moments.js
function quoted(sentence) {
  if (typeof sentence !== "string") return null;
  const a = sentence.indexOf("“");
  const b = sentence.lastIndexOf("”");
  return a >= 0 && b > a ? sentence.slice(a + 1, b) : null;
}
function replyIdOf(row) {
  const re = { response_started: /^Started reply (\S+)/, agent_done: /^Reply (\S+) ended/, response_done: /^Host saw reply (\S+) end:/, response_cancelled: /^Host marked reply (\S+) cancelled/ }[row.kind];
  const m = re ? re.exec(row.sentence ?? "") : null;
  return m && m[1] !== "unknown" ? m[1] : null;
}
function usageOf(row) {
  if (row?.kind !== "log") return null;
  const m = /^gemini usage gen=(\d+) total_tokens=(\d+)\b/.exec(quoted(row.sentence) ?? "");
  return m ? { gen: Number(m[1]), total: Number(m[2]) } : null;
}
var DECIDED = { look_up: "look something up first", wait: "wait", respond: "reply" };
function decidedTo(sentence) {
  const m = /^Decided to (\S+)/.exec(sentence ?? "");
  return m ? m[1] : null;
}
function quietLine(row) {
  const s = row.sentence ?? "";
  if (row.kind === "link_lost") return { text: "Lost the connection to the agent. Anything open is now unsure.", tone: "warn" };
  if (row.kind === "link_resumed") return { text: "Connected again. What happened meanwhile isn't shown.", tone: "gap" };
  if (row.kind === "heartbeat_stale") return { text: "The agent went quiet (no heartbeat)", tone: "warn" };
  if (row.kind === "heartbeat_resumed") return { text: "The agent is answering again", tone: "faint" };
  if (/^journal_(replaced|shrank|rewritten|missing)$/.test(row.kind) && /^Host journal/.test(s)) return { text: "Unfold's host log changed files: its timings before and after aren't compared", tone: "gap" };
  if (row.status === "gap") return null;
  switch (row.kind) {
    case "log": {
      const note = quoted(s);
      if (!note || usageOf(row)) return null;
      if (/^gemini ready\b/.test(note)) return { text: "Voice model is ready", tone: "faint" };
      const level = /^Agent note \((\w+)\)/.exec(s)?.[1];
      if (level === "error") return { text: "Unfold reported an error", tone: "bad" };
      if (level === "warn") return { text: "Unfold reported a warning", tone: "warn" };
      return null;
    }
    case "mute_applied":
      return { text: /muted at the host/.test(s) && !/unmuted/.test(s) ? "Microphone muted" : "Microphone unmuted", tone: "faint" };
    case "call_devices_opened":
      return { text: "Voice woke up", tone: "faint" };
    case "call_devices_released":
      return { text: "Voice went to sleep", tone: "faint" };
    case "link_up":
      return row.lane === "host" ? { text: "Connected to the agent", tone: "faint" } : null;
    case "link_down":
      return { text: "Lost the connection to the agent", tone: "warn" };
    case "journal_fault":
      return { text: "Couldn't save history", tone: "bad" };
    case "command_rejected":
      return { text: "A message was refused", tone: "bad" };
    case "outbox_fault":
      return { text: "Couldn't pass something on to the agent", tone: "bad" };
    case "rejected":
      return { text: "The agent refused something", tone: "bad" };
    case "speaker_cleared":
      return { text: "Stopped speaking", tone: "faint" };
    default:
      return null;
  }
}
var OPEN = /* @__PURE__ */ new Set(["pending", "attempted"]);
var TERMINAL = /* @__PURE__ */ new Set(["completed", "stopped", "failed"]);
function moments(rows, episodes, { live = true } = {}) {
  const sorted = [...rows].sort((a, b) => a.observed_at - b.observed_at);
  const byEp = /* @__PURE__ */ new Map();
  for (const r of sorted) {
    if (!r.episode || r.status === "gap") continue;
    if (!byEp.has(r.episode)) byEp.set(r.episode, []);
    byEp.get(r.episode).push(r);
  }
  const out = [];
  const seenEp = /* @__PURE__ */ new Set();
  for (const r of sorted) {
    if (r.episode && r.status !== "gap") {
      if (seenEp.has(r.episode)) continue;
      seenEp.add(r.episode);
      out.push(...episodeMoments(episodes[r.episode] ?? null, byEp.get(r.episode), live));
      continue;
    }
    if (r.kind === "input_transcript" && r.lane === "agentd") {
      const text = quoted(r.sentence);
      if (text) out.push({ key: `h:${r.id}`, type: "heard", at: r.observed_at, last_at: r.observed_at, text, final: /\(final;/.test(r.sentence), episode: null, rows: [r.id], status: r.status });
      continue;
    }
    const q = quietLine(r);
    if (!q) continue;
    const prev = out.at(-1);
    if (prev?.type === "line" && prev.text === q.text) {
      prev.count += 1;
      prev.at = r.observed_at;
      prev.rows.push(r.id);
      continue;
    }
    out.push({ key: `l:${r.id}`, type: "line", at: r.observed_at, text: q.text, tone: q.tone, note: Boolean(q.note), count: 1, rows: [r.id], row: r });
  }
  return out.sort((a, b) => a.at - b.at);
}
function episodeMoments(ep, rows, live) {
  if (!rows?.length) return [];
  const out = [];
  const transcripts = rows.filter((r) => r.kind === "input_transcript" && r.lane === "agentd");
  const typed = rows.find((r) => ["command_written", "command_admitted", "command_submitted", "user_text"].includes(r.kind));
  const delta = rows.filter((r) => r.kind === "agent_delta").at(-1);
  const started = rows.find((r) => r.kind === "response_started");
  const decision = rows.find((r) => r.kind === "decision");
  const startedIds = rows.filter((r) => r.kind === "response_started" && r.lane === "agentd").map(replyIdOf);
  const endedIds = new Set(rows.filter((r) => ["agent_done", "response_done", "response_cancelled"].includes(r.kind) && TERMINAL.has(r.status)).map(replyIdOf).filter(Boolean));
  const unended = startedIds.some((rid) => !rid || !endedIds.has(rid));
  const spoken = rows.some((r) => r.kind === "playback" && r.lane === "host" && r.status === "completed");
  const status = !live && ep && OPEN.has(ep.status) ? "unknown" : ep?.status ?? "unknown";
  const ids = rows.map((r) => r.id);
  const id = ep?.id ?? rows[0].episode;
  if (transcripts.length) {
    const last = transcripts.at(-1);
    const text = quoted(last.sentence);
    if (text) out.push({ key: `h:${id}`, type: "heard", at: transcripts[0].observed_at, last_at: last.observed_at, text, final: /\(final;/.test(last.sentence), episode: id, rows: ids, status });
  }
  const typedText = typed ? quoted(typed.sentence) : null;
  if (typed && typedText && typed.kind === "user_text") out.push({ key: `t:${id}`, type: "heard", typed: true, at: typed.observed_at, last_at: typed.observed_at, text: typedText, final: true, episode: id, rows: ids, status });
  if (delta || started) {
    const to = decision ? decidedTo(decision.sentence) : null;
    if (to && to !== "respond") out.push({ key: `d:${id}`, type: "line", at: decision.observed_at, text: `Chose to ${DECIDED[to] ?? to.replace(/_/g, " ")}`, tone: "faint", count: 1, episode: id, rows: ids, decided: to, open: false });
    const anchor = started ?? delta;
    out.push({
      key: `r:${id}`,
      type: "reply",
      at: anchor.observed_at,
      last_at: rows.at(-1).observed_at,
      text: delta ? quoted(delta.sentence) : null,
      status,
      open: OPEN.has(status),
      // seen in progress, and the panel is live: may animate
      // No outcome seen: never quiet, whatever the time or the link. Also uncertain while any reply
      // started in this episode has not seen its own end (an episode joined by a shared id can hold
      // several; the episode's outcome may be another one's). This only adds doubt, never removes it.
      uncertain: !TERMINAL.has(ep?.status) || unended,
      spoken,
      toTyped: Boolean(typed),
      decided: decision ? decidedTo(decision.sentence) : null,
      duration_ms: ep?.duration_ms ?? null,
      episode: id,
      rows: ids
    });
  } else if (decision) {
    const ended = rows.some((r) => ["agent_done", "response_done", "response_cancelled", "command_finished", "command_rejected"].includes(r.kind) && TERMINAL.has(r.status));
    const to = decidedTo(decision.sentence);
    if (to) out.push({ key: `d:${id}`, type: "line", at: decision.observed_at, text: `Chose to ${DECIDED[to] ?? to.replace(/_/g, " ")}`, tone: "faint", count: 1, episode: id, rows: ids, decided: to, open: live && to !== "wait" && !ended, uncertain: to !== "wait" && !ended });
  } else if (typed) {
    out.push({ key: `c:${id}`, type: "line", at: typed.observed_at, text: TERMINAL.has(ep?.status) ? "A typed message" : "Got a typed message, no reply yet", tone: "faint", count: 1, episode: id, rows: ids, open: OPEN.has(status), uncertain: !TERMINAL.has(ep?.status) });
  } else if (!transcripts.length) {
    for (const r of rows) {
      const q = quietLine(r);
      if (q) {
        out.push({ key: `e:${id}`, type: "line", at: r.observed_at, text: q.text, tone: q.tone, count: 1, episode: id, rows: ids, row: r });
        break;
      }
    }
  }
  return out;
}
var REPLY_FRESH_MS = 9e4;
var DECISION_FRESH_MS = 6e4;
var uncertain = (m) => Boolean(m.uncertain) && (m.type === "reply" || m.type === "line");
function nowLine(ms, fresh, now) {
  if (fresh.stream.state !== "live") return { text: /: connecting$/.test(fresh.stream.label) ? "Connecting…" : "Out of touch, reconnecting", tone: "faint", state: "unknown" };
  if (fresh.agent.state === "down") return { text: "The agent isn't connected", tone: "warn", state: "unknown" };
  if (fresh.agent.state !== "live") return { text: "Not sure what Alex is doing (the agent's heartbeat is late)", tone: "faint", state: "unknown" };
  const pending = ms.filter(uncertain);
  const reply = pending.filter((m) => m.type === "reply").at(-1);
  if (reply?.open && now - (reply.last_at ?? reply.at) < REPLY_FRESH_MS) return { text: "Replying…", tone: "accent", state: "busy", pulse: true };
  const hearing = ms.filter((m) => m.type === "heard" && !m.final && !m.typed && now - m.last_at < 4e3).at(-1);
  if (hearing) return { text: "Transcribing…", tone: "accent", state: "busy", pulse: true };
  const line2 = pending.filter((m) => m.type === "line").at(-1);
  if (line2?.open && now - line2.at < DECISION_FRESH_MS && (!reply || line2.at > reply.at)) return { text: `${what(line2)}, no reply yet`, tone: "accent", state: "busy", pulse: true };
  const last = pending.at(-1);
  if (last?.type === "reply") return { text: "Not sure how the last reply ended (no end seen)", tone: "warn", state: "unknown", stale: true, since: last.last_at ?? last.at };
  if (last) return { text: `${what(last)}, no reply seen since`, tone: "warn", state: "unknown", stale: true, since: last.at };
  const lastReply = ms.filter((m) => m.type === "reply").at(-1);
  return { text: "Quiet", tone: "muted", state: "idle", since: lastReply ? lastReply.last_at : null };
}
var what = (m) => m.key.startsWith("c:") ? "Got your message" : `Chose to ${DECIDED[m.decided] ?? String(m.decided).replace(/_/g, " ")}`;
function captionOf(m, now = null) {
  if (m.type === "heard") return m.typed ? "typed" : m.final ? "heard" : "heard (not final)";
  if (m.type !== "reply") return "";
  const bits = [];
  if (m.open && now != null && now - (m.last_at ?? m.at) >= REPLY_FRESH_MS) bits.push("no end seen yet");
  else if (m.open) bits.push(m.text ? "replying" : "starting a reply");
  else if (m.status === "stopped") bits.push("stopped");
  else if (m.status === "failed") bits.push("didn't finish");
  else if (m.uncertain || m.status === "unknown") bits.push("not sure how it ended");
  if (m.toTyped) bits.push("to a typed message");
  return bits.join(" · ");
}

// src/metrics.js
var PRICES = Object.freeze({
  id: "gemini-api-pricing@2026-10-19",
  source: "https://ai.google.dev/gemini-api/docs/pricing",
  page_updated: "2026-10-19 UTC",
  verified: "2026-10-22",
  currency: "USD",
  unit: "per 1M tokens",
  tier: "paid, standard",
  models: Object.freeze({
    "gemini-3.8-live": Object.freeze({ text_in: 0.75, audio_in: 3, text_out: 4.5, audio_out: 12 }),
    "gemini-3.8-live-extended-thinking": Object.freeze({ text_in: 0.75, audio_in: 3, text_out: 4.5, audio_out: 12 }),
    "gemini-3.1-flash-live-preview": Object.freeze({ text_in: 0.75, audio_in: 3, text_out: 4.5, audio_out: 12 }),
    "gemini-2.5-flash-native-audio-preview-12-2025": Object.freeze({ text_in: 0.5, audio_in: 3, text_out: 2, audio_out: 12 })
  })
});
var ref = (r) => r?.ref ?? {};
var isHost = (r, kind) => r.lane === "host" && r.kind === kind;
var isAgent = (r, kind) => r.lane === "agentd" && r.kind === kind;
var time = (v) => typeof v === "number" && Number.isFinite(v) ? v : null;
var hostT = (r) => time(r?.clock?.t_ms);
var agentT = (r) => time(r?.clock?.t_ns);
function span(name, start, end, clock2, why = null) {
  const base = { name, start: start ? { kind: start.kind, row: start.id } : null, end: end ? { kind: end.kind, row: end.id } : null, clock: clock2 };
  if (why) return { ...base, ms: null, why };
  if (!start || !end) return { ...base, ms: null, why: !start ? "its start was not observed" : "its end was not observed" };
  if (clock2 === "host") {
    if (ref(start).host_life == null || ref(end).host_life == null) return { ...base, ms: null, why: "host process not established (no started record observed for it)" };
    if (ref(start).host_life !== ref(end).host_life) return { ...base, ms: null, why: "start and end come from different host processes" };
    const a2 = hostT(start);
    const b2 = hostT(end);
    if (a2 == null || b2 == null) return { ...base, ms: null, why: `the ${a2 == null && b2 == null ? "start and end times were" : a2 == null ? "start time was" : "end time was"} not reported` };
    const ms = b2 - a2;
    return ms >= 0 ? { ...base, ms } : { ...base, ms: null, why: "clock went backwards" };
  }
  if (!ref(start).producer || ref(start).producer !== ref(end).producer) return { ...base, ms: null, why: "start and end come from different agent boots" };
  if (ref(end).continuation) return { ...base, ms: null, why: "the first event was evicted; its first time is unknown" };
  const a = agentT(start);
  const b = agentT(end);
  if (a == null || b == null) return { ...base, ms: null, why: `the ${a == null && b == null ? "start and end times were" : a == null ? "start time was" : "end time was"} not reported` };
  const ns = b - a;
  return ns >= 0 ? { ...base, ms: ns / 1e6 } : { ...base, ms: null, why: "clock went backwards" };
}
function replyMetrics(m, byId) {
  const own = m.rows.map((id) => byId.get(id)).filter(Boolean);
  const replies = [...new Set(own.filter((r) => r.kind === "response_started").map((r) => ref(r).response_id).filter(Boolean))];
  const out = { reply: null, typed: false, status: null, spans: [], playback: "not reported", tokens: { value: null, why: "the agent's usage report names no reply (needs the emitter change in the receipt)" }, cost: { value: null, why: "needs per-reply usage with billable categories" } };
  if (replies.length !== 1) return { ...out, why: replies.length ? `${replies.length} replies share this episode: not attributed` : "no reply start observed" };
  const R = replies[0];
  out.reply = R;
  const hStarts = own.filter((r) => isHost(r, "response_started") && ref(r).response_id === R);
  const aStarts = own.filter((r) => isAgent(r, "response_started") && ref(r).response_id === R);
  const ambiguous = hStarts.length > 1 ? `reply ${R} was started ${hStarts.length} times on the host (${new Set(hStarts.map((r) => ref(r).host_life)).size > 1 ? "in different host processes" : "in one process"})` : aStarts.length > 1 ? `reply ${R} was started ${aStarts.length} times by the agent (${new Set(aStarts.map((r) => ref(r).producer)).size > 1 ? "in different agent boots" : "in one boot"})` : hStarts[0] && aStarts[0] && ref(hStarts[0]).request_id != null && ref(aStarts[0]).request_id != null && ref(hStarts[0]).request_id !== ref(aStarts[0]).request_id ? `the host and the agent bind reply ${R} to different requests` : null;
  if (ambiguous) return { ...out, why: `${ambiguous}: the id is ambiguous, not attributed` };
  const hStart = hStarts[0] ?? null;
  const aStart = aStarts[0] ?? null;
  const life = hStart ? ref(hStart).host_life : null;
  const boot = aStart ? ref(aStart).producer : null;
  const inHost = (r) => life != null && ref(r).host_life === life;
  const inBoot = (r) => boot != null && ref(r).producer === boot;
  const pick = (rows, inId) => ({ row: rows.find(inId) ?? null, other: rows.find((r) => !inId(r)) ?? null });
  const hostOf = (kind, f = () => true) => own.filter((r) => isHost(r, kind) && f(r));
  const agentOf = (kind, f = () => true) => own.filter((r) => isAgent(r, kind) && f(r));
  const ofR = (r) => ref(r).response_id === R;
  const hDone = pick(hostOf("response_done", ofR), inHost);
  const hPlay = pick(hostOf("playback", (r) => ofR(r) && ref(r).phase === "started"), inHost);
  const aDelta = pick(agentOf("agent_delta", ofR), inBoot);
  const aDone = pick(agentOf("agent_done", ofR), inBoot);
  out.status = ref(hDone.row).status ?? ref(aDone.row).status ?? null;
  const Qh = hStart ? ref(hStart).request_id ?? null : null;
  const Qa = aStart ? ref(aStart).request_id ?? null : null;
  const hCmds = Qh ? hostOf("command_written", (r) => ref(r).command_id === Qh) : [];
  const aCmds = Qa ? agentOf("command_admitted", (r) => ref(r).command_id === Qa && ref(r).status === "admitted") : [];
  if (hCmds.length > 1 || aCmds.length > 1) return { ...out, why: `request ${hCmds.length > 1 ? Qh : Qa} was typed more than once (${hCmds.length > 1 ? "by the host" : "by the agent"}): the id is ambiguous, not attributed` };
  const hCmd = pick(hCmds, inHost);
  const aCmd = pick(aCmds, inBoot);
  const hostChain = !hStart ? "the reply's start on the host was not observed (its request binding is unknown)" : life == null ? "host process not established (no started record observed for it)" : null;
  const agentChain = !aStart ? "the agent's own start for this reply (its request binding) was not observed" : boot == null ? "the agent boot is unknown" : null;
  const chain = (name, start, end, clock2, whyChain, idName) => {
    if (whyChain) return span(name, start.row ?? start.other, end.row ?? end.other, clock2, whyChain);
    if (!start.row) return span(name, null, end.row, clock2, start.other ? `its start comes from another ${idName}` : "its start was not observed");
    if (!end.row) return span(name, start.row, null, clock2, end.other ? `its end comes from another ${idName} than its start` : "its end was not observed");
    return span(name, start.row, end.row, clock2);
  };
  const one = (row) => ({ row, other: null });
  out.typed = Boolean(hCmds.length || aCmds.length);
  if (out.typed) out.spans.push(chain("reply finished", hCmd, hDone, "host", hostChain, "host process"));
  out.spans.push(chain("reply duration", one(hStart), hDone, "host", hostChain, "host process"));
  if (hPlay.row) {
    out.playback = "reported";
    out.spans.push(out.typed ? chain("playback started", hCmd, hPlay, "host", hostChain, "host process") : chain("playback started after the reply began", one(hStart), hPlay, "host", hostChain, "host process"));
  }
  if (out.typed) out.spans.push(chain("first text received", aCmd, aDelta, "agent", agentChain, "agent boot"));
  out.spans.push({ name: "provider time to first token", ms: null, why: "not instrumented (the provider adapter emits no first-token time)", clock: null, start: null, end: null });
  return out;
}
function usageReports(rows) {
  const seen = /* @__PURE__ */ new Set();
  const reports = [];
  for (const r of rows) {
    const x = ref(r);
    if (x.tag !== "provider_usage") continue;
    const key = r.event_id ?? r.id;
    if (seen.has(key)) continue;
    seen.add(key);
    reports.push({ row: r.id, gen: x.gen, total_tokens: x.total_tokens, producer: x.producer });
  }
  return reports;
}

// src/trajectory/taxonomy.mjs
var LANES = Object.freeze(["Hear", "Think", "Speak", "Act", "Life"]);
var LANE = Object.freeze({ HEAR: 0, THINK: 1, SPEAK: 2, ACT: 3, LIFE: 4 });
var GROUPS = Object.freeze([
  { id: "you", label: "You" },
  { id: "unfold", label: "Alex" },
  { id: "voice", label: "Voice" },
  { id: "control", label: "Control" },
  { id: "signals", label: "Signals" },
  { id: "faults", label: "Faults & gaps" }
]);
var KINDS = Object.freeze({
  voice: { label: "YOU · VOICE", short: "YOU", icon: "mic", color: ["#2563eb", "#60a5fa"], lane: LANE.HEAR, group: "you", upstream: "user" },
  typed: { label: "YOU · TYPED", short: "YOU", icon: "keyboard", color: ["#2563eb", "#60a5fa"], outlined: true, lane: LANE.HEAR, group: "you", upstream: "user" },
  vad: { label: "VAD", short: "VAD", icon: "audio-waveform", color: ["#0891b2", "#22d3ee"], lane: LANE.HEAR, group: "voice", upstream: "context" },
  unfold: { label: "Alex", short: "Alex", icon: "sparkles", color: ["#7c3aed", "#a78bfa"], lane: LANE.THINK, group: "unfold", upstream: "message" },
  speaking: { label: "SPEAKING", short: "SPEAKING", icon: "volume-2", color: ["#c026d3", "#e879f9"], lane: LANE.SPEAK, group: "voice", upstream: "context" },
  // Audio the agent generated or received: not a host playback report.
  audio: { label: "AUDIO OUT (generated)", short: "AUDIO", icon: "audio-lines", color: ["#a21caf", "#d8b4fe"], outlined: true, lane: LANE.SPEAK, group: "voice", upstream: "context" },
  interrupt: { label: "INTERRUPT", short: "INTERRUPT", icon: "zap", color: ["#ea580c", "#fb923c"], lane: LANE.SPEAK, group: "voice", upstream: "context" },
  echo: { label: "ECHO GUARD", short: "ECHO", icon: "shield", color: ["#0d9488", "#2dd4bf"], lane: LANE.HEAR, group: "signals", upstream: "context" },
  decision: { label: "DECISION", short: "DECISION", icon: "git-branch", color: ["#b45309", "#fbbf24"], lane: LANE.ACT, group: "unfold", upstream: "context" },
  context: { label: "CONTEXT", short: "CONTEXT", icon: "book-open", color: ["#15803d", "#4ade80"], lane: LANE.ACT, group: "unfold", upstream: "context" },
  command: { label: "COMMAND", short: "COMMAND", icon: "terminal", color: ["#4f46e5", "#818cf8"], lane: LANE.ACT, group: "control", upstream: "context" },
  mic: { label: "MIC / CALL", short: "MIC", icon: "mic-off", color: ["#475569", "#94a3b8"], lane: LANE.LIFE, group: "control", upstream: "context" },
  call: { label: "MIC / CALL", short: "CALL", icon: "phone", color: ["#475569", "#94a3b8"], lane: LANE.LIFE, group: "control", upstream: "context" },
  link: { label: "LINK", short: "LINK", icon: "plug", color: ["#6b7280", "#9ca3af"], lane: LANE.LIFE, group: "control", upstream: "context" },
  signal: { label: "SIGNAL", short: "SIGNAL", icon: "radio", color: ["#64748b", "#94a3b8"], quiet: true, lane: LANE.LIFE, group: "signals", upstream: "context" },
  fault: { label: "FAULT", short: "FAULT", icon: "triangle-alert", color: ["#dc2626", "#f87171"], lane: LANE.LIFE, group: "faults", upstream: "context" },
  gap: { label: "GAP", short: "GAP", icon: "unlink", color: ["#ca8a04", "#facc15"], dashed: true, lane: LANE.LIFE, group: "faults", upstream: "context" },
  media: { label: "MEDIA", short: "MEDIA", icon: "image", color: ["#6b7280", "#9ca3af"], lane: LANE.LIFE, group: "control", upstream: "context" }
});
var REPLY_PARTS = /* @__PURE__ */ new Set(["response_started", "agent_delta", "agent_done", "response_done", "reply_text", "command_finished"]);
var TRANSCRIPT = /* @__PURE__ */ new Set(["input_transcript"]);
function kindOf(row) {
  const k = row.kind;
  const lane = row.lane;
  if (lane === "mind") {
    if (/^journal_|seq_gap|link_lost|link_resumed|preload|panel_stream_lost/.test(k) || row.status === "gap") return "gap";
    return "signal";
  }
  if (REPLY_PARTS.has(k) || TRANSCRIPT.has(k)) return null;
  switch (k) {
    case "user_text":
    case "command_submitted":
    case "message_submitted":
      return "typed";
    case "local_vad_onset":
    case "user_audio":
    case "user_audio_end":
    case "audio_ingress":
    case "input_audio_start":
    case "input_audio_end":
      return "vad";
    case "playback":
    case "message_playback_reported":
      return "speaking";
    case "agent_audio":
    case "message_audio_added":
      return "audio";
    case "response_cancelled":
    case "cancel":
    case "cancel_written":
    case "speaker_cleared":
    case "message_stop_requested":
    case "stop_requested":
      return "interrupt";
    case "echo_gate":
    case "echo_probe":
      return "echo";
    case "decision":
    case "provider_turn_signaled":
      return "decision";
    case "context_restore":
    case "model_context_checked":
    case "note_added":
      return "context";
    case "command_written":
    case "command_admitted":
      return "command";
    case "mute_request":
    case "mute_applied":
      return "mic";
    case "call_request":
    case "call_devices_opened":
    case "call_devices_released":
    case "call":
      return "call";
    case "started":
    case "link_up":
    case "link_down":
    case "hello":
    case "attach":
    case "ready":
    case "quit_requested":
    case "quit":
      return "link";
    case "provider_signal":
    case "heartbeat":
    case "agent_status_reported":
      return "signal";
    case "rejected":
    case "journal_fault":
    case "request_rejected":
    case "history_save_failed":
      return "fault";
    case "media_stored":
      return "media";
    case "log":
      return row.ref?.level === "error" || row.ref?.level === "warn" ? "fault" : "signal";
    default:
      return row.status === "failed" ? "fault" : "signal";
  }
}

// src/trajectory/adapter.mjs
var ref2 = (r) => r?.ref ?? {};
var finite = (v) => typeof v === "number" && Number.isFinite(v);
var hostT2 = (r) => finite(r?.clock?.t_ms) ? r.clock.t_ms : null;
var agentT2 = (r) => finite(r?.clock?.t_ns) ? r.clock.t_ns / 1e6 : null;
function pairSpan(start, end) {
  if (!start || !end) return { ms: null, why: !start ? "its start was not observed" : "its end was not observed", clock: null };
  if (start.lane !== end.lane) return { ms: null, why: "start and end come from different producers (clocks are never mixed)", clock: null };
  if (start.lane === "host") {
    const a = ref2(start).host_life;
    const b = ref2(end).host_life;
    if (a == null || b == null) return { ms: null, why: "host process not established (no started record observed for it)", clock: null };
    if (a !== b) return { ms: null, why: "start and end come from different host processes", clock: null };
    const s = hostT2(start);
    const e = hostT2(end);
    if (s == null || e == null) return { ms: null, why: "a time was not reported", clock: null };
    return e >= s ? { ms: e - s, clock: "host" } : { ms: null, why: "clock went backwards", clock: null };
  }
  if (start.lane === "agentd") {
    if (!ref2(start).producer || ref2(start).producer !== ref2(end).producer) return { ms: null, why: "start and end come from different agent boots", clock: null };
    const s = agentT2(start);
    const e = agentT2(end);
    if (s == null || e == null) return { ms: null, why: "a time was not reported", clock: null };
    return e >= s ? { ms: e - s, clock: "agent" } : { ms: null, why: "clock went backwards", clock: null };
  }
  return { ms: null, why: "no producer clock", clock: null };
}
var fmt = (ms) => ms == null ? null : ms < 1e3 ? `${Math.round(ms)} ms` : `${(ms / 1e3).toFixed(ms < 1e4 ? 2 : 1)} s`;
function textOf(row) {
  const q = quoted(row.sentence);
  return q ?? row.sentence ?? row.kind;
}
var shortPaths = (text) => typeof text === "string" ? text.replace(/(?:~|\/(?:Users|home|private|var|tmp|opt))(?:\/[^\s/:;,()]+(?: [^\s/:;,()]+)*)+/g, (p) => `…/${p.split("/").at(-1)}`) : text;
var scrubbed = /* @__PURE__ */ new WeakMap();
function scrubDeep(v) {
  if (typeof v === "string") return shortPaths(v);
  if (Array.isArray(v)) return v.map(scrubDeep);
  if (v && typeof v === "object") return Object.fromEntries(Object.entries(v).map(([k, x]) => [k, scrubDeep(x)]));
  return v;
}
function scrubRow(row) {
  if (!row || typeof row !== "object") return row;
  let out = scrubbed.get(row);
  if (!out) {
    out = scrubDeep(row);
    scrubbed.set(row, out);
  }
  return out;
}
function rowText(kind, row) {
  return shortPaths(rowTextRaw(kind, row));
}
function rowTextRaw(kind, row) {
  const r = ref2(row);
  switch (kind) {
    case "vad":
      return row.sentence ?? (r.level != null ? `possible speech start · ${Math.round(r.level)} dBFS (not proof anyone spoke)` : "possible speech start (not proof anyone spoke)");
    case "speaking":
      return r.phase === "started" ? "playback started (host report)" : r.phase === "finished" ? "playback finished (host report; not proof it was heard)" : r.phase === "cleared" ? "playback cleared (host report)" : "playback reported (host)";
    case "audio":
      return "audio generated by the agent (not proof it was played)";
    case "interrupt":
      return row.kind === "speaker_cleared" ? "speaker cleared" : row.kind === "response_cancelled" ? `reply ${r.response_id ?? ""} cancelled`.replace("  ", " ") : "stop requested";
    case "echo":
      return row.sentence ?? "echo check (outcome not stated)";
    case "decision": {
      const to = decidedTo(row.sentence);
      return to ? `decided: ${to.replace(/_/g, " ")}` : row.sentence;
    }
    case "signal":
      return r.signal ?? r.tag ?? String(row.kind ?? "signal").replace(/_/g, " ");
    default:
      return row.sentence ?? String(row.kind ?? "event").replace(/_/g, " ");
  }
}
function cell(base) {
  const k = KINDS[base.unfoldKind];
  return {
    kind: k.upstream,
    unfoldLane: k.lane,
    timeSeconds: null,
    unfoldSpan: "instant",
    ...base,
    text: shortPaths(base.text),
    inputDetail: shortPaths(base.inputDetail)
  };
}
var at = (row) => row ? { kind: row.kind, row: row.id } : null;
var sameLife = (a, b) => a?.lane === "host" && b?.lane === "host" && ref2(a).host_life != null && ref2(a).host_life === ref2(b).host_life;
var sameBoot = (a, b) => a?.lane === "agentd" && b?.lane === "agentd" && ref2(a).producer != null && ref2(a).producer === ref2(b).producer;
function replyCell(epRows, byId, idx, cmdIndex = /* @__PURE__ */ new Map()) {
  const m = { type: "reply", rows: epRows.map((r) => r.id) };
  const met = replyMetrics(m, byId);
  const deltas = epRows.filter((r) => r.kind === "agent_delta" || r.kind === "reply_text");
  const text = deltas.length ? textOf(deltas.at(-1)) : null;
  const hStart = epRows.find((r) => r.kind === "response_started" && r.lane === "host" && ref2(r).response_id === met.reply) ?? null;
  const aStart = epRows.find((r) => r.kind === "response_started" && r.lane === "agentd" && ref2(r).response_id === met.reply) ?? null;
  const started = hStart ?? aStart ?? epRows.find((r) => r.kind === "response_started");
  const duration = met.spans.find((s) => s.name === "reply duration");
  const measured = !met.why && duration?.ms != null;
  const parts = epRows.filter((r) => REPLY_PARTS.has(r.kind));
  const ofR = (r) => met.reply != null && !met.why && ref2(r).response_id === met.reply;
  const mine = (r) => ofR(r) && (sameLife(r, hStart) || sameBoot(r, aStart));
  const stops = epRows.filter((r) => (r.kind === "cancel" || r.kind === "cancel_written") && mine(r));
  const cancels = epRows.filter((r) => r.kind === "response_cancelled" && r.lane === "host" && mine(r));
  const cleared = epRows.filter((r) => r.kind === "playback" && ref2(r).phase === "cleared" && ofR(r) && sameLife(r, hStart));
  const foreignEnds = met.why || met.status ? [] : epRows.filter((r) => ofR(r) && (r.kind === "response_done" || r.kind === "agent_done") && !(sameLife(r, hStart) || sameBoot(r, aStart)));
  const outcome = met.why ? null : met.status ?? (cancels.length ? "cancelled" : null);
  const outcomeWhy = outcome == null && foreignEnds.length ? "its end was reported by another host process or agent boot: not attributed" : null;
  return cell({
    unfoldKind: "unfold",
    recordId: `unfold:reply:${started?.id ?? parts[0]?.id}`,
    index: idx,
    text: text ?? (met.reply ? `reply ${met.reply} (no text seen)` : "a reply (no text seen)"),
    outputDetail: text ?? void 0,
    startedAt: (started ?? parts[0])?.observed_at ?? null,
    timeSeconds: measured ? duration.ms / 1e3 : null,
    unfoldDurationMs: measured ? duration.ms : null,
    unfoldSpan: measured ? "measured" : "unknown",
    unfoldClock: measured ? "host" : null,
    unfoldTiming: met.why ? [{ name: "timing", ms: null, why: met.why }] : met.spans.map((s) => ({ name: s.name, ms: s.ms, why: s.why ?? null, clock: s.clock, start: s.start, end: s.end })),
    unfoldStatus: met.status,
    unfoldOutcome: outcome,
    unfoldOutcomeWhy: outcomeWhy,
    // Typed only when the reply's request names exactly one command written in the reply's own
    // host process (replyMetrics reads the episode; this checks the whole projection).
    unfoldTyped: !met.why && met.typed === true && hStart != null && ref2(hStart).host_life != null && (cmdIndex.get(ref2(hStart).request_id) ?? []).filter((r) => r.kind === "command_written" && ref2(r).host_life === ref2(hStart).host_life).length === 1,
    unfoldCancelledBy: cancels.map((r) => r.id),
    unfoldStopRequested: stops.map((r) => r.id),
    unfoldPlaybackCleared: cleared.map((r) => r.id),
    unfoldHostLife: hStart ? ref2(hStart).host_life ?? null : null,
    unfoldPlayback: met.playback,
    unfoldReply: met.why ? null : met.reply,
    unfoldRequest: started ? ref2(started).request_id ?? null : null,
    unfoldWhy: met.why ?? null,
    isError: !met.why && met.status === "failed",
    unfoldRows: [...new Set([...parts, ...cancels, ...stops].map((r) => r.id))]
  });
}
function playbackCells(rows) {
  const out = [];
  const groups = /* @__PURE__ */ new Map();
  for (const r of rows) {
    const key = ref2(r).response_id != null && ref2(r).host_life != null ? `${ref2(r).response_id}|${ref2(r).host_life}` : `row:${r.id}`;
    if (!groups.has(key)) groups.set(key, []);
    groups.get(key).push(r);
  }
  for (const group of groups.values()) {
    const R = ref2(group[0]).response_id ?? null;
    const starts = group.filter((r) => ref2(r).phase === "started");
    const ends = group.filter((r) => ref2(r).phase === "finished" || ref2(r).phase === "cleared");
    let span2;
    if (starts.length === 1 && ends.length === 1) span2 = pairSpan(starts[0], ends[0]);
    else if (starts.length > 1 || ends.length > 1) span2 = { ms: null, clock: null, why: `${starts.length} playback start${starts.length === 1 ? "" : "s"} and ${ends.length} end${ends.length === 1 ? "" : "s"} for reply ${R} in one host process: which interval ended is not established` };
    else span2 = { ms: null, clock: null, why: starts.length ? "no end reported" : "its start was not reported" };
    const end = ends.length === 1 ? ends[0] : null;
    const first = group[0];
    out.push(cell({
      unfoldKind: "speaking",
      recordId: `unfold:play:${first.id}`,
      index: 0,
      text: span2.ms != null ? end.kind === "playback" && ref2(end).phase === "cleared" ? "playback cut off (host report: cleared)" : "playback reported (handed to the speaker; not proof it was heard)" : group.length === 1 ? rowTextRaw("speaking", first) : `playback reports for reply ${R} (interval not established)`,
      startedAt: first.observed_at,
      timeSeconds: span2.ms != null ? span2.ms / 1e3 : null,
      unfoldDurationMs: span2.ms,
      unfoldSpan: span2.ms != null ? "measured" : "unknown",
      unfoldClock: span2.clock,
      unfoldTiming: [{ name: "playback (host report)", ms: span2.ms, why: span2.ms == null ? span2.why : null, clock: span2.clock, start: starts.length === 1 ? at(starts[0]) : null, end: end ? at(end) : null }],
      unfoldReplyId: R,
      unfoldConflict: starts.length > 1 || ends.length > 1,
      unfoldLife: ref2(group[0]).host_life ?? null,
      unfoldRows: group.map((r) => r.id)
    }));
  }
  return out;
}
function commandCells(rows, cmdIndex) {
  const out = [];
  const byId = /* @__PURE__ */ new Map();
  for (const r of rows) {
    const id = ref2(r).command_id ?? r.id;
    if (!byId.has(id)) byId.set(id, []);
    byId.get(id).push(r);
  }
  for (const [id, group] of byId) {
    const all = cmdIndex.get(id) ?? group;
    const ownWrites = group.filter((r) => r.kind === "command_written");
    const written = ownWrites.length === 1 ? ownWrites[0] : null;
    const life = written ? ref2(written).host_life ?? null : null;
    const writesInLife = life == null ? [] : all.filter((r) => r.kind === "command_written" && ref2(r).host_life === life);
    const finishes = all.filter((r) => r.kind === "command_finished" && r.lane === "host");
    const finishesInLife = life == null ? [] : finishes.filter((r) => ref2(r).host_life === life);
    const admits = all.filter((r) => r.kind === "command_admitted");
    const admitted = admits.length === 1 ? admits[0] : null;
    const why = ownWrites.length > 1 || writesInLife.length > 1 ? `command ${id} was sent more than once in one host process: not attributed` : written && life == null ? "host process not established (no started record observed for it): not attributed" : written && finishesInLife.length > 1 ? `command ${id} finished ${finishesInLife.length} times in its host process: not attributed` : written && finishesInLife.length === 0 && finishes.length > 0 ? "its finish comes from a different host process: not attributed" : !written && finishes.length > 0 ? "its write was not observed: the finish is not attributed" : null;
    const finished = !why && written && finishesInLife.length === 1 ? finishesInLife[0] : null;
    const span2 = why ? { ms: null, why, clock: null } : written && finished ? pairSpan(written, finished) : { ms: null, why: !written ? "not sent by this host log" : "no finish observed", clock: null };
    const outcome = finished ? ref2(finished).status ?? "finished" : null;
    const first = written ?? group.find((r) => r.kind === "command_admitted") ?? group[0];
    const parts = [`command ${id}`, written ? "sent (host)" : null, admitted ? `${ref2(admitted).status ?? "admitted"} (agent)` : null, outcome ? `${outcome} (host)` : why ? "outcome not attributed" : null].filter(Boolean);
    out.push(cell({
      unfoldKind: "command",
      recordId: `unfold:cmd:${first.id}`,
      unfoldCommand: ref2(first).command_id ?? null,
      index: 0,
      text: parts.join(" · "),
      startedAt: first.observed_at,
      timeSeconds: span2.ms != null ? span2.ms / 1e3 : null,
      unfoldDurationMs: span2.ms,
      unfoldSpan: span2.ms != null ? "measured" : written || finishes.length ? "unknown" : "instant",
      unfoldClock: span2.clock,
      unfoldTiming: [{ name: "command (sent -> finished)", ms: span2.ms, why: span2.ms == null ? span2.why : null, clock: span2.clock, start: at(written), end: at(finished) }],
      unfoldOutcome: outcome,
      unfoldOutcomeWhy: why,
      isError: outcome === "failed" || !why && admitted != null && ref2(admitted).status === "rejected",
      unfoldRows: group.map((r) => r.id)
    }));
  }
  return out;
}
function foldedSignals(rows) {
  if (!rows.length) return [];
  const signals = rows.filter((r) => kindOf(r) === "signal").length;
  const echo = rows.filter((r) => kindOf(r) === "echo").length;
  const parts = [signals ? `${signals} signal${signals > 1 ? "s" : ""}` : null, echo ? `${echo} echo check${echo > 1 ? "s" : ""}` : null].filter(Boolean);
  return [cell({
    unfoldKind: signals ? "signal" : "echo",
    recordId: `unfold:fold:${rows[0].id}`,
    index: 0,
    text: `⌁ ${parts.join(" · ")}`,
    startedAt: rows[0].observed_at,
    unfoldFolded: rows.map((r) => ({ id: r.id, kind: kindOf(r), text: rowText(kindOf(r), r) })),
    unfoldRows: rows.map((r) => r.id)
  }), ...rows.map((r) => cell({
    unfoldKind: kindOf(r),
    recordId: `unfold:row:${r.id}`,
    index: 0,
    text: rowText(kindOf(r), r),
    startedAt: r.observed_at + 1e-6,
    unfoldQuiet: true,
    unfoldRows: [r.id]
  }))];
}
var NO_ASSOCIATION = "not available: the projection links no utterance to a reply (a reply names only a stream or request id)";
function sectionCells(rows, byId, idx, cmdIndex) {
  const cells = [];
  const order = (c) => c.startedAt ?? Infinity;
  const hasReply = rows.some((r) => r.kind === "response_started" || r.kind === "agent_delta" || r.kind === "reply_text");
  const utterances = [];
  let open = null;
  for (const r of rows.filter((x) => x.kind === "input_transcript")) {
    const u = ref2(r).utterance_id ?? null;
    if (!open || u !== null && open.u !== u || u === null && open.closed) {
      open = { u, rows: [], closed: false };
      utterances.push(open);
    }
    open.rows.push(r);
    if (/\(final;/.test(r.sentence ?? "")) open.closed = true;
  }
  for (const { rows: group } of utterances) {
    const last = group.at(-1);
    const final = /\(final;/.test(last.sentence ?? "");
    const text = textOf(last);
    cells.push(cell({ unfoldKind: "voice", recordId: `unfold:heard:${group[0].id}`, index: 0, text: final ? text : `${text} (heard, partial)`, inputDetail: text, startedAt: group[0].observed_at, unfoldAssociation: hasReply ? "same Mind episode as the reply" : NO_ASSOCIATION, unfoldRows: group.map((r) => r.id) }));
  }
  const command = rows.find((r) => r.kind === "command_written" || r.kind === "command_admitted" && r.lane === "agentd");
  if (command && !rows.some((r) => kindOf(r) === "typed")) cells.push(cell({ unfoldKind: "typed", recordId: `unfold:typed:${command.id}`, index: 0, text: "typed message (its text is in the chat)", inputDetail: `Typed request ${ref2(command).command_id ?? "unknown"}`, startedAt: command.observed_at - 1e-3, unfoldRows: [command.id] }));
  if (hasReply) cells.push(replyCell(rows, byId, 0, cmdIndex));
  cells.push(...playbackCells(rows.filter((r) => kindOf(r) === "speaking")));
  cells.push(...commandCells(rows.filter((r) => kindOf(r) === "command" || r.kind === "command_finished"), cmdIndex));
  const quiet = [];
  for (const r of rows) {
    const k = kindOf(r);
    if (!k || k === "speaking" || k === "command") continue;
    if (k === "signal" || k === "echo") {
      quiet.push(r);
      continue;
    }
    const typedText = k === "typed" ? textOf(r) : null;
    cells.push(cell({
      unfoldKind: k,
      recordId: `unfold:row:${r.id}`,
      index: 0,
      text: typedText ?? rowText(k, r),
      ...k === "typed" ? { inputDetail: typedText } : {},
      startedAt: r.observed_at,
      isError: k === "fault",
      unfoldRows: [r.id]
    }));
  }
  cells.push(...foldedSignals(quiet));
  const reply = cells.find((c) => c.unfoldKind === "unfold");
  for (const c of cells) if (c.unfoldKind === "typed") c.unfoldAssociation = reply?.unfoldTyped ? "the reply names this command, sent in its own host process" : reply ? "not established: the reply chain does not tie this command to the reply (missing, reused or from another process)" : "no reply in this episode";
  cells.sort((a, b) => order(a) - order(b));
  for (const c of cells) c.index = idx();
  return cells;
}
var hostAt = (r) => r?.lane === "host" && ref2(r).host_life != null && finite(r.clock?.t_ms) ? { clock: "host", life: ref2(r).host_life, t: r.clock.t_ms } : null;
var agentAt = (r) => r?.lane === "agentd" && ref2(r).producer && finite(r.clock?.t_ns) ? { clock: "agent", life: ref2(r).producer, t: r.clock.t_ns / 1e6 } : null;
var clockAt = (r) => hostAt(r) ?? agentAt(r);
function placeInterval(entry, lane, name, byId) {
  if (!entry) return null;
  const s = entry.start ? clockAt(byId.get(entry.start.row)) : null;
  const e = entry.end ? clockAt(byId.get(entry.end.row)) : null;
  const base = { lane, name, startRow: entry.start?.row ?? null, endRow: entry.end?.row ?? null, why: entry.why ?? null };
  if (entry.ms != null && s && e && s.clock === e.clock && s.life === e.life && e.t >= s.t) return { ...base, clock: s.clock, life: s.life, start: s.t, end: e.t, shape: e.t === s.t ? "zero" : "span" };
  if (s) return { ...base, clock: s.clock, life: s.life, start: s.t, end: null, shape: "start", why: entry.why ?? "end not observed" };
  if (e) return { ...base, clock: e.clock, life: e.life, start: null, end: e.t, shape: "end", why: entry.why ?? "start not observed" };
  return null;
}
function placementsOf(c, byId) {
  const lane = KINDS[c.unfoldKind].lane;
  const timing = (n) => c.unfoldTiming?.find((x) => x.name === n);
  const out = [];
  if (c.unfoldKind === "unfold") {
    if (c.unfoldWhy) return { placements: [], off: "reply identity not attributed" };
    const h = placeInterval(timing("reply duration"), lane, "host-observed reply", byId);
    if (h && h.clock === "host") out.push(h);
    const f = placeInterval(timing("first text received"), lane, "first text received", byId);
    if (f && f.clock === "agent") out.push(f);
    if (!h) {
      const aStart = (c.unfoldRows ?? []).map((id) => byId.get(id)).find((r) => r?.lane === "agentd" && r.kind === "response_started" && ref2(r).response_id === c.unfoldReply);
      const at2 = agentAt(aStart);
      if (at2) out.push({ lane, name: "agent-observed reply start", clock: "agent", life: at2.life, start: at2.t, end: null, shape: "start", startRow: aStart.id, endRow: null, why: "the reply duration is measured on the host clock; no host start was observed" });
    }
  } else if (c.unfoldKind === "speaking" || c.unfoldKind === "command") {
    if (c.unfoldConflict) return { placements: [], off: "conflicting reports: which interval is meant is not established" };
    const p = placeInterval(c.unfoldTiming?.[0], lane, c.unfoldKind === "speaking" ? "playback (host report)" : "command (sent → finished)", byId);
    if (p) out.push(p);
  } else {
    const first = (c.unfoldRows ?? []).map((id) => byId.get(id)).find((r) => clockAt(r));
    const at2 = first ? clockAt(first) : null;
    if (at2) out.push({ lane, name: KINDS[c.unfoldKind].label, clock: at2.clock, life: at2.life, start: at2.t, end: null, shape: "tick", startRow: first.id, endRow: null, why: null });
  }
  if (out.length) return { placements: out, off: null };
  const rows = (c.unfoldRows ?? []).map((id) => byId.get(id)).filter(Boolean);
  return { placements: [], off: rows.some((r) => r.lane === "host" && ref2(r).host_life == null) ? "host process not established (no started record observed)" : rows.some((r) => r.lane === "host" || r.lane === "agentd") ? "no valid producer time" : "no producer clock (a Mind observation)" };
}
function turnCard(turn, cells) {
  const reply = cells.find((c) => c.unfoldKind === "unfold");
  const typed = reply?.unfoldTyped === true;
  const voice = !typed && cells.some((c) => c.unfoldKind === "voice");
  const first = reply?.unfoldTiming?.find((s) => s.name === "first text received" && s.ms != null);
  const mine = reply?.unfoldReply != null && reply.unfoldHostLife != null ? cells.filter((c) => c.unfoldKind === "speaking" && c.unfoldReplyId === reply.unfoldReply && c.unfoldLife === reply.unfoldHostLife) : [];
  const speaking = mine.length === 1 && mine[0].unfoldSpan === "measured" ? mine[0].unfoldDurationMs : null;
  const cancelled = (reply?.unfoldCancelledBy?.length ?? 0) > 0 && reply.unfoldOutcome === "cancelled";
  const chips = [
    typed ? "typed" : voice ? "voice" : null,
    first ? `first text ${fmt(first.ms)}` : null,
    speaking != null ? `speaking ${fmt(speaking)}` : null,
    cancelled ? "⚡ cancelled (host)" : null,
    (reply?.unfoldPlaybackCleared?.length ?? 0) > 0 ? "playback cleared" : null,
    (reply?.unfoldStopRequested?.length ?? 0) > 0 && !cancelled ? "stop requested" : null,
    reply?.unfoldWhy ? "timing not attributed" : null
  ].filter(Boolean);
  return { icon: typed ? "keyboard" : voice ? "mic" : "sparkles", label: `Turn ${turn}`, chips };
}
function buildUnfoldTrajectory(state) {
  const rows = (state.rows ?? []).map(scrubRow).sort((a, b) => a.observed_at - b.observed_at);
  const byId = new Map(rows.map((r) => [r.id, r]));
  const arrivals = state.arrivals instanceof Map ? state.arrivals : null;
  let n = 0;
  const idx = () => ++n;
  const cmdIndex = /* @__PURE__ */ new Map();
  for (const r of rows) {
    if (!["command_written", "command_admitted", "command_finished"].includes(r.kind) || ref2(r).command_id == null) continue;
    if (!cmdIndex.has(ref2(r).command_id)) cmdIndex.set(ref2(r).command_id, []);
    cmdIndex.get(ref2(r).command_id).push(r);
  }
  const sections = [];
  const byEpisode = /* @__PURE__ */ new Map();
  for (const r of rows) {
    if (r.episode && r.status !== "gap") {
      if (!byEpisode.has(r.episode)) {
        byEpisode.set(r.episode, []);
        sections.push({ episode: r.episode, rows: byEpisode.get(r.episode) });
      }
      byEpisode.get(r.episode).push(r);
    } else {
      const last = sections.at(-1);
      if (last && last.episode === null) last.rows.push(r);
      else sections.push({ episode: null, rows: [r] });
    }
  }
  const turns = [];
  const cards = /* @__PURE__ */ new Map();
  let turnNo = 0;
  for (const sec of sections) {
    const cells = sectionCells(sec.rows, byId, idx, cmdIndex);
    if (!cells.length) continue;
    for (const c of cells) {
      const { placements, off } = placementsOf(c, byId);
      c.unfoldPlacements = placements;
      c.unfoldOffAxis = off;
    }
    if (arrivals) for (const c of cells) c.unfoldArrival = Math.max(-1, ...c.unfoldRows.map((id) => arrivals.get(id) ?? -1));
    const reply = cells.some((c) => c.unfoldKind === "unfold");
    const turn = sec.episode !== null && reply ? ++turnNo : null;
    if (turn !== null) cards.set(turn, turnCard(turn, cells));
    const card = turn !== null ? cards.get(turn) : null;
    const title = card ? card.icon === "keyboard" ? "Typed turn" : card.icon === "mic" ? "Voice turn" : "Reply" : cells.some((c) => c.unfoldKind === "voice") ? "Heard (no reply linked)" : "Between turns";
    turns.push({ turn, unfoldEpisode: sec.episode, unfoldEpisodes: sec.episode === null ? [] : [sec.episode], groups: [{ title, cells }] });
  }
  const all = turns.flatMap((t) => t.groups.flatMap((g) => g.cells));
  const counts = {};
  for (const c of all) if (!c.unfoldQuiet) counts[KINDS[c.unfoldKind].group] = (counts[KINDS[c.unfoldKind].group] ?? 0) + (c.unfoldFolded?.length ?? 1);
  const firsts = all.filter((c) => c.unfoldKind === "unfold").map((c) => c.unfoldTiming?.find((s) => s.name === "first text received" && s.ms != null)?.ms).filter((v) => v != null);
  const strip = {
    turns: turnNo,
    avgFirstTextMs: firsts.length ? firsts.reduce((a, b) => a + b, 0) / firsts.length : null,
    firstTextCoverage: `${firsts.length} of ${all.filter((c) => c.unfoldKind === "unfold").length}`,
    interrupts: all.filter((c) => c.unfoldKind === "interrupt").length,
    faults: all.filter((c) => c.unfoldKind === "fault").length,
    tokens: "not linked yet",
    usageReports: usageReports(rows).length
  };
  return { turns, cards, lastIndex: n, counts, strip };
}
function filterTurns(turns, enabled) {
  const on = (group) => !enabled || enabled.has(group);
  const signals = on("signals");
  const keep = (c) => c.unfoldFolded ? !signals : c.unfoldQuiet ? signals : on(KINDS[c.unfoldKind].group);
  return turns.map((t) => ({ ...t, groups: t.groups.map((g) => ({ ...g, cells: g.cells.filter(keep) })) })).filter((t) => t.groups.some((g) => g.cells.length));
}
var DEFAULT_GROUPS = ["you", "unfold", "voice", "control", "faults"];

// src/trajectory/status.mjs
var OUTCOME = Object.freeze({ completed: "complete", cancelled: "unfold-cancelled", failed: "error", rejected: "error", interrupted: "unfold-other" });
var outcomeState = (s) => s == null ? null : Object.hasOwn(OUTCOME, s) ? OUTCOME[s] : "unfold-other";
function stateOf(cell2) {
  switch (cell2.unfoldKind) {
    case "unfold":
      if (cell2.unfoldWhy || cell2.unfoldOutcomeWhy) return "unfold-unavailable";
      return outcomeState(cell2.unfoldOutcome) ?? "unfold-pending";
    case "command":
      if (cell2.unfoldOutcomeWhy) return "unfold-unavailable";
      return outcomeState(cell2.unfoldOutcome) ?? "unfold-pending";
    case "fault":
      return "error";
    default:
      return "unfold-observed";
  }
}
var STATUS_EN = {
  "unfold.status.pending": "No end observed yet",
  "unfold.status.cancelled": "Cancelled",
  "unfold.status.unavailable": "Not attributed",
  "unfold.status.other": "Ended (status not classified)",
  "unfold.status.observed": "Observed (no outcome claimed)"
};
function timelineDetail(cell2) {
  return cell2.unfoldSpan === "measured" && Number.isFinite(cell2.unfoldDurationMs) ? { durationMs: Math.max(0, cell2.unfoldDurationMs) } : {};
}

// src/trajectory/icons.generated.mjs
var ICONS = { "audio-lines": [["path", { "d": "M2 10v3" }], ["path", { "d": "M6 6v11" }], ["path", { "d": "M10 3v18" }], ["path", { "d": "M14 8v7" }], ["path", { "d": "M18 5v13" }], ["path", { "d": "M22 10v3" }]], "audio-waveform": [["path", { "d": "M2 13a2 2 0 0 0 2-2V7a2 2 0 0 1 4 0v13a2 2 0 0 0 4 0V4a2 2 0 0 1 4 0v13a2 2 0 0 0 4 0v-4a2 2 0 0 1 2-2" }]], "book-open": [["path", { "d": "M12 7v14" }], ["path", { "d": "M3 18a1 1 0 0 1-1-1V4a1 1 0 0 1 1-1h5a4 4 0 0 1 4 4 4 4 0 0 1 4-4h5a1 1 0 0 1 1 1v13a1 1 0 0 1-1 1h-6a3 3 0 0 0-3 3 3 3 0 0 0-3-3z" }]], "git-branch": [["line", { "x1": "6", "x2": "6", "y1": "3", "y2": "15" }], ["circle", { "cx": "18", "cy": "6", "r": "3" }], ["circle", { "cx": "6", "cy": "18", "r": "3" }], ["path", { "d": "M18 9a9 9 0 0 1-9 9" }]], "image": [["rect", { "width": "18", "height": "18", "x": "3", "y": "3", "rx": "2", "ry": "2" }], ["circle", { "cx": "9", "cy": "9", "r": "2" }], ["path", { "d": "m21 15-3.086-3.086a2 2 0 0 0-2.828 0L6 21" }]], "keyboard": [["path", { "d": "M10 8h.01" }], ["path", { "d": "M12 12h.01" }], ["path", { "d": "M14 8h.01" }], ["path", { "d": "M16 12h.01" }], ["path", { "d": "M18 8h.01" }], ["path", { "d": "M6 8h.01" }], ["path", { "d": "M7 16h10" }], ["path", { "d": "M8 12h.01" }], ["rect", { "width": "20", "height": "16", "x": "2", "y": "4", "rx": "2" }]], "mic": [["path", { "d": "M12 2a3 3 0 0 0-3 3v7a3 3 0 0 0 6 0V5a3 3 0 0 0-3-3Z" }], ["path", { "d": "M19 10v2a7 7 0 0 1-14 0v-2" }], ["line", { "x1": "12", "x2": "12", "y1": "19", "y2": "22" }]], "mic-off": [["line", { "x1": "2", "x2": "22", "y1": "2", "y2": "22" }], ["path", { "d": "M18.89 13.23A7.12 7.12 0 0 0 19 12v-2" }], ["path", { "d": "M5 10v2a7 7 0 0 0 12 5" }], ["path", { "d": "M15 9.34V5a3 3 0 0 0-5.68-1.33" }], ["path", { "d": "M9 9v3a3 3 0 0 0 5.12 2.12" }], ["line", { "x1": "12", "x2": "12", "y1": "19", "y2": "22" }]], "phone": [["path", { "d": "M22 16.92v3a2 2 0 0 1-2.18 2 19.79 19.79 0 0 1-8.63-3.07 19.5 19.5 0 0 1-6-6 19.79 19.79 0 0 1-3.07-8.67A2 2 0 0 1 4.11 2h3a2 2 0 0 1 2 1.72 12.84 12.84 0 0 0 .7 2.81 2 2 0 0 1-.45 2.11L8.09 9.91a16 16 0 0 0 6 6l1.27-1.27a2 2 0 0 1 2.11-.45 12.84 12.84 0 0 0 2.81.7A2 2 0 0 1 22 16.92z" }]], "plug": [["path", { "d": "M12 22v-5" }], ["path", { "d": "M9 8V2" }], ["path", { "d": "M15 8V2" }], ["path", { "d": "M18 8v5a4 4 0 0 1-4 4h-4a4 4 0 0 1-4-4V8Z" }]], "radio": [["path", { "d": "M4.9 19.1C1 15.2 1 8.8 4.9 4.9" }], ["path", { "d": "M7.8 16.2c-2.3-2.3-2.3-6.1 0-8.5" }], ["circle", { "cx": "12", "cy": "12", "r": "2" }], ["path", { "d": "M16.2 7.8c2.3 2.3 2.3 6.1 0 8.5" }], ["path", { "d": "M19.1 4.9C23 8.8 23 15.1 19.1 19" }]], "shield": [["path", { "d": "M20 13c0 5-3.5 7.5-7.66 8.95a1 1 0 0 1-.67-.01C7.5 20.5 4 18 4 13V6a1 1 0 0 1 1-1c2 0 4.5-1.2 6.24-2.72a1.17 1.17 0 0 1 1.52 0C14.51 3.81 17 5 19 5a1 1 0 0 1 1 1z" }]], "sparkles": [["path", { "d": "M9.937 15.5A2 2 0 0 0 8.5 14.063l-6.135-1.582a.5.5 0 0 1 0-.962L8.5 9.936A2 2 0 0 0 9.937 8.5l1.582-6.135a.5.5 0 0 1 .963 0L14.063 8.5A2 2 0 0 0 15.5 9.937l6.135 1.581a.5.5 0 0 1 0 .964L15.5 14.063a2 2 0 0 0-1.437 1.437l-1.582 6.135a.5.5 0 0 1-.963 0z" }], ["path", { "d": "M20 3v4" }], ["path", { "d": "M22 5h-4" }], ["path", { "d": "M4 17v2" }], ["path", { "d": "M5 18H3" }]], "terminal": [["polyline", { "points": "4 17 10 11 4 5" }], ["line", { "x1": "12", "x2": "20", "y1": "19", "y2": "19" }]], "triangle-alert": [["path", { "d": "m21.73 18-8-14a2 2 0 0 0-3.48 0l-8 14A2 2 0 0 0 4 21h16a2 2 0 0 0 1.73-3" }], ["path", { "d": "M12 9v4" }], ["path", { "d": "M12 17h.01" }]], "unlink": [["path", { "d": "m18.84 12.25 1.72-1.71h-.02a5.004 5.004 0 0 0-.12-7.07 5.006 5.006 0 0 0-6.95 0l-1.72 1.71" }], ["path", { "d": "m5.17 11.75-1.71 1.71a5.004 5.004 0 0 0 .12 7.07 5.006 5.006 0 0 0 6.95 0l1.71-1.71" }], ["line", { "x1": "8", "x2": "8", "y1": "2", "y2": "5" }], ["line", { "x1": "2", "x2": "5", "y1": "8", "y2": "8" }], ["line", { "x1": "16", "x2": "16", "y1": "19", "y2": "22" }], ["line", { "x1": "19", "x2": "22", "y1": "16", "y2": "16" }]], "volume-2": [["path", { "d": "M11 4.702a.705.705 0 0 0-1.203-.498L6.413 7.587A1.4 1.4 0 0 1 5.416 8H3a1 1 0 0 0-1 1v6a1 1 0 0 0 1 1h2.416a1.4 1.4 0 0 1 .997.413l3.383 3.384A.705.705 0 0 0 11 19.298z" }], ["path", { "d": "M16 9a5 5 0 0 1 0 6" }], ["path", { "d": "M19.364 18.364a9 9 0 0 0 0-12.728" }]], "zap": [["path", { "d": "M4 14a1 1 0 0 1-.78-1.63l9.9-10.2a.5.5 0 0 1 .86.46l-1.92 6.02A1 1 0 0 0 13 10h7a1 1 0 0 1 .78 1.63l-9.9 10.2a.5.5 0 0 1-.86-.46l1.92-6.02A1 1 0 0 0 11 14z" }]] };

// src/client/trajectory-view.jsx
var import_jsx_runtime2 = require("react/jsx-runtime");
var STATUS_LABELS = {
  complete: "Completed",
  error: "Failed",
  "unfold-pending": STATUS_EN["unfold.status.pending"],
  "unfold-cancelled": STATUS_EN["unfold.status.cancelled"],
  "unfold-unavailable": STATUS_EN["unfold.status.unavailable"],
  "unfold-other": STATUS_EN["unfold.status.other"],
  "unfold-observed": STATUS_EN["unfold.status.observed"]
};
function LucideIcon({ name, size = 12 }) {
  const nodes = ICONS[name];
  if (!nodes) return null;
  return /* @__PURE__ */ (0, import_jsx_runtime2.jsx)("svg", { width: size, height: size, viewBox: "0 0 24 24", fill: "none", stroke: "currentColor", strokeWidth: "2", strokeLinecap: "round", strokeLinejoin: "round", "aria-hidden": "true", children: nodes.map(([tag, attrs], i) => {
    if (tag === "path") return /* @__PURE__ */ (0, import_jsx_runtime2.jsx)("path", { ...attrs }, i);
    if (tag === "line") return /* @__PURE__ */ (0, import_jsx_runtime2.jsx)("line", { ...attrs }, i);
    if (tag === "circle") return /* @__PURE__ */ (0, import_jsx_runtime2.jsx)("circle", { ...attrs }, i);
    if (tag === "rect") return /* @__PURE__ */ (0, import_jsx_runtime2.jsx)("rect", { ...attrs }, i);
    if (tag === "polyline") return /* @__PURE__ */ (0, import_jsx_runtime2.jsx)("polyline", { ...attrs }, i);
    return null;
  }) });
}
var init = { rows: [], episodes: {}, link: null, stream: "opening" };
function reduce(s, { event, data }) {
  switch (event) {
    case "open":
      return { ...s, stream: "open" };
    case "error":
      return { ...s, stream: "reconnecting" };
    case "snapshot":
      return { ...s, rows: data.rows ?? [], episodes: Object.fromEntries((data.episodes ?? []).map((e) => [e.id, e])), link: data.link ?? null, stream: "open" };
    case "row":
      return { ...s, rows: [...s.rows, data].slice(-400) };
    case "row-updated":
      return { ...s, rows: s.rows.map((r) => r.id === data.id ? data : r) };
    case "evicted":
      return { ...s, rows: s.rows.filter((r) => r.id !== data.id) };
    case "episode":
      return { ...s, episodes: { ...s.episodes, [data.id]: data } };
    case "episode-removed": {
      const { [data.id]: _, ...rest } = s.episodes;
      return { ...s, episodes: rest };
    }
    case "merged": {
      const { [data.from]: _, ...rest } = s.episodes;
      return { ...s, episodes: rest, rows: s.rows.map((r) => r.episode === data.from ? { ...r, episode: data.into } : r) };
    }
    case "link":
      return { ...s, link: data };
    default:
      return s;
  }
}
function TrajectoryBody({ mindRoute = "api/alex-mind", sessionId = null, rootSession = "alex-root" } = {}) {
  const [s, dispatch] = (0, import_react2.useReducer)(reduce, init);
  const [enabledGroups, setEnabledGroups] = (0, import_react2.useState)(() => new Set(DEFAULT_GROUPS));
  const [selectedId, setSelectedId] = (0, import_react2.useState)(null);
  const wrongSession = sessionId !== null && sessionId !== rootSession;
  (0, import_react2.useEffect)(() => {
    if (wrongSession) return void 0;
    const es = new EventSource(new URL(`${mindRoute}/stream`, document.baseURI));
    for (const ev of ["snapshot", "row", "row-updated", "evicted", "episode", "episode-removed", "merged", "link"]) {
      es.addEventListener(ev, (e) => dispatch({ event: ev, data: JSON.parse(e.data) }));
    }
    es.onopen = () => dispatch({ event: "open" });
    es.onerror = () => dispatch({ event: "error" });
    return () => es.close();
  }, [mindRoute, wrongSession]);
  const built = (0, import_react2.useMemo)(() => buildUnfoldTrajectory({ rows: s.rows, episodes: s.episodes }), [s.rows, s.episodes]);
  const visibleTurns = (0, import_react2.useMemo)(() => filterTurns(built.turns, enabledGroups), [built.turns, enabledGroups]);
  const allCells = (0, import_react2.useMemo)(() => visibleTurns.flatMap((t) => t.groups.flatMap((g) => g.cells)), [visibleTurns]);
  const selected = (0, import_react2.useMemo)(() => allCells.find((c) => c.recordId === selectedId) ?? null, [allCells, selectedId]);
  if (wrongSession) {
    return /* @__PURE__ */ (0, import_jsx_runtime2.jsx)("div", { "data-alex": "trajectory", className: "alex-ui", style: { padding: 16 }, children: /* @__PURE__ */ (0, import_jsx_runtime2.jsxs)("div", { className: "alex-card", children: [
      /* @__PURE__ */ (0, import_jsx_runtime2.jsx)("div", { className: "alex-label", children: "Alex Trajectory" }),
      /* @__PURE__ */ (0, import_jsx_runtime2.jsxs)("div", { style: { opacity: 0.75 }, children: [
        "This view shows the live 5-lane trajectory of the Alex session (",
        /* @__PURE__ */ (0, import_jsx_runtime2.jsx)("code", { children: rootSession }),
        "). Upstream Trajectory remains available for other sessions."
      ] })
    ] }) });
  }
  const toggleGroup = (id) => {
    setEnabledGroups((prev) => {
      const next = new Set(prev);
      if (next.has(id)) next.delete(id);
      else next.add(id);
      return next;
    });
  };
  return /* @__PURE__ */ (0, import_jsx_runtime2.jsxs)("div", { "data-alex": "trajectory", className: "alex-ui", style: { padding: 10, fontSize: 12, overflow: "auto", height: "100%" }, children: [
    /* @__PURE__ */ (0, import_jsx_runtime2.jsxs)("div", { style: { display: "flex", justifyContent: "space-between", flexWrap: "wrap", gap: 6, marginBottom: 8, opacity: 0.85 }, children: [
      /* @__PURE__ */ (0, import_jsx_runtime2.jsxs)("span", { style: { display: "inline-flex", alignItems: "center", gap: 6 }, children: [
        /* @__PURE__ */ (0, import_jsx_runtime2.jsx)(Dot, { tone: s.stream === "open" ? "ok" : "warn", pulse: s.stream === "open" }),
        /* @__PURE__ */ (0, import_jsx_runtime2.jsx)("strong", { children: "Alex Trajectory" }),
        " · ",
        built.strip.turns,
        " turns · ",
        allCells.length,
        " steps"
      ] }),
      /* @__PURE__ */ (0, import_jsx_runtime2.jsxs)("span", { className: "alex-mono", children: [
        built.strip.avgFirstTextMs != null ? `avg first text ${Math.round(built.strip.avgFirstTextMs)} ms` : "awaiting turns",
        built.strip.faults > 0 ? ` · ${built.strip.faults} faults` : ""
      ] })
    ] }),
    /* @__PURE__ */ (0, import_jsx_runtime2.jsx)("div", { style: { display: "flex", flexWrap: "wrap", gap: 4, marginBottom: 8 }, children: GROUPS.map((g) => {
      const on = enabledGroups.has(g.id);
      const count = built.counts[g.id] ?? 0;
      return /* @__PURE__ */ (0, import_jsx_runtime2.jsxs)(
        "button",
        {
          type: "button",
          onClick: () => toggleGroup(g.id),
          style: {
            padding: "2px 7px",
            borderRadius: 999,
            fontSize: 11,
            cursor: "pointer",
            border: "1px solid var(--alex-line)",
            background: on ? "var(--alex-hover)" : "transparent",
            opacity: on ? 1 : 0.45
          },
          children: [
            g.label,
            count > 0 ? ` (${count})` : ""
          ]
        },
        g.id
      );
    }) }),
    /* @__PURE__ */ (0, import_jsx_runtime2.jsxs)("div", { className: "alex-card", style: { padding: "6px 8px" }, children: [
      /* @__PURE__ */ (0, import_jsx_runtime2.jsx)("div", { className: "alex-label", style: { marginBottom: 4 }, children: "5-Lane Overview" }),
      LANES.map((laneName, laneIdx) => {
        const dots = allCells.slice(-80).map((c, idx) => ({ c, idx })).filter(({ c }) => c.unfoldLane === laneIdx);
        return /* @__PURE__ */ (0, import_jsx_runtime2.jsxs)("div", { style: { display: "grid", gridTemplateColumns: "44px 1fr", alignItems: "center", gap: 6, height: 15 }, children: [
          /* @__PURE__ */ (0, import_jsx_runtime2.jsx)("span", { style: { fontSize: 10, opacity: 0.65 }, children: laneName }),
          /* @__PURE__ */ (0, import_jsx_runtime2.jsx)("div", { style: { position: "relative", height: 10, background: "var(--alex-soft)", borderRadius: 3 }, children: dots.map(({ c, idx }) => {
            const total = Math.max(1, Math.min(80, allCells.length));
            const leftPct = idx / total * 100;
            const k = KINDS[c.unfoldKind];
            return /* @__PURE__ */ (0, import_jsx_runtime2.jsx)(
              "button",
              {
                type: "button",
                title: `${k?.label ?? c.unfoldKind}: ${redactText(String(c.text ?? "")).slice(0, 80)}`,
                onClick: () => setSelectedId(c.recordId),
                style: {
                  position: "absolute",
                  left: `${leftPct}%`,
                  top: 1,
                  width: c.unfoldSpan === "measured" ? 8 : 5,
                  height: 8,
                  padding: 0,
                  border: selectedId === c.recordId ? "1px solid currentColor" : "none",
                  borderRadius: 2,
                  cursor: "pointer",
                  background: k?.color?.[1] ?? "var(--alex-accent)"
                }
              },
              c.recordId
            );
          }) })
        ] }, laneName);
      })
    ] }),
    visibleTurns.length === 0 && /* @__PURE__ */ (0, import_jsx_runtime2.jsx)("div", { style: { padding: 12, opacity: 0.65 }, children: "No trajectory steps observed yet. Send a prompt to Alex to watch all 5 lanes populate live." }),
    [...visibleTurns].reverse().map((sec, sIdx) => {
      const card = sec.turn != null ? built.cards.get(sec.turn) : null;
      return /* @__PURE__ */ (0, import_jsx_runtime2.jsxs)("div", { className: "alex-card", style: { padding: "6px 8px" }, children: [
        /* @__PURE__ */ (0, import_jsx_runtime2.jsxs)("div", { style: { display: "flex", justifyContent: "space-between", marginBottom: 4, fontSize: 11, opacity: 0.8 }, children: [
          /* @__PURE__ */ (0, import_jsx_runtime2.jsx)("strong", { children: sec.turn != null ? `Turn ${sec.turn}${card?.label ? ` · ${card.label}` : ""}` : sec.groups[0]?.title ?? "Between" }),
          /* @__PURE__ */ (0, import_jsx_runtime2.jsxs)("span", { className: "alex-mono", children: [
            sec.groups.reduce((n, g) => n + g.cells.length, 0),
            " steps"
          ] })
        ] }),
        sec.groups.flatMap((g) => g.cells).map((cell2) => {
          const k = KINDS[cell2.unfoldKind];
          const st = stateOf(cell2);
          const detail = timelineDetail(cell2);
          const active = selectedId === cell2.recordId;
          return /* @__PURE__ */ (0, import_jsx_runtime2.jsxs)(
            "div",
            {
              onClick: () => setSelectedId(cell2.recordId),
              style: {
                display: "grid",
                gridTemplateColumns: "auto 1fr auto",
                alignItems: "center",
                gap: 6,
                padding: "4px 4px",
                cursor: "pointer",
                borderTop: "1px solid var(--alex-line)",
                background: active ? "var(--alex-hover)" : "transparent"
              },
              children: [
                /* @__PURE__ */ (0, import_jsx_runtime2.jsxs)("span", { style: { display: "inline-flex", alignItems: "center", gap: 4, fontSize: 10, fontWeight: 600, color: k?.color?.[1] ?? "inherit" }, children: [
                  /* @__PURE__ */ (0, import_jsx_runtime2.jsx)(LucideIcon, { name: k?.icon, size: 11 }),
                  k?.short ?? cell2.unfoldKind
                ] }),
                /* @__PURE__ */ (0, import_jsx_runtime2.jsx)("span", { style: { overflow: "hidden", textOverflow: "ellipsis", whiteSpace: "nowrap" }, children: redactText(String(cell2.text ?? "")) }),
                /* @__PURE__ */ (0, import_jsx_runtime2.jsx)("span", { className: "alex-mono", style: { opacity: 0.65, fontSize: 10 }, children: detail.durationMs != null ? `${Math.round(detail.durationMs)} ms` : Number.isFinite(cell2.startedAt) ? clockS(cell2.startedAt) : STATUS_LABELS[st] ?? st })
              ]
            },
            cell2.recordId
          );
        })
      ] }, sec.unfoldEpisode ?? `sec-${sIdx}`);
    }),
    selected && /* @__PURE__ */ (0, import_jsx_runtime2.jsxs)("div", { className: "alex-card", children: [
      /* @__PURE__ */ (0, import_jsx_runtime2.jsxs)("div", { style: { display: "flex", justifyContent: "space-between", marginBottom: 4 }, children: [
        /* @__PURE__ */ (0, import_jsx_runtime2.jsxs)("div", { className: "alex-label", style: { marginBottom: 0 }, children: [
          "Inspector · ",
          KINDS[selected.unfoldKind]?.label ?? selected.unfoldKind
        ] }),
        /* @__PURE__ */ (0, import_jsx_runtime2.jsx)("button", { type: "button", onClick: () => setSelectedId(null), style: { fontSize: 11, cursor: "pointer" }, children: "Close" })
      ] }),
      /* @__PURE__ */ (0, import_jsx_runtime2.jsxs)("div", { className: "alex-row", children: [
        /* @__PURE__ */ (0, import_jsx_runtime2.jsx)("span", { children: "Status" }),
        /* @__PURE__ */ (0, import_jsx_runtime2.jsx)("span", { className: "alex-mono", children: STATUS_LABELS[stateOf(selected)] ?? stateOf(selected) })
      ] }),
      /* @__PURE__ */ (0, import_jsx_runtime2.jsxs)("div", { className: "alex-row", children: [
        /* @__PURE__ */ (0, import_jsx_runtime2.jsx)("span", { children: "Lane" }),
        /* @__PURE__ */ (0, import_jsx_runtime2.jsx)("span", { className: "alex-mono", children: LANES[selected.unfoldLane] ?? "—" })
      ] }),
      (selected.unfoldTiming ?? []).map((t, idx) => /* @__PURE__ */ (0, import_jsx_runtime2.jsxs)("div", { className: "alex-row", children: [
        /* @__PURE__ */ (0, import_jsx_runtime2.jsx)("span", { children: t.name }),
        /* @__PURE__ */ (0, import_jsx_runtime2.jsx)("span", { className: "alex-mono", children: t.ms != null ? `${Math.round(t.ms)} ms (${t.clock ?? "measured"})` : t.why ?? "not measured" })
      ] }, idx)),
      /* @__PURE__ */ (0, import_jsx_runtime2.jsx)("div", { style: { marginTop: 6, fontSize: 11, opacity: 0.85, whiteSpace: "pre-wrap" }, children: redactText(String(selected.text ?? "")) })
    ] })
  ] });
}

// src/client/strings.js
var ANSWER_WITH_ZH = {
  "Unfold is not reachable from here right now": "现在无法从这里连接 Unfold",
  "Unfold's model list could not be read right now": "现在无法读取 Unfold 的模型列表",
  "Unfold does not offer that model or level now": "Unfold 现在不提供这个模型或级别",
  "Unfold needs your confirmation before it sends your messages there": "需要你确认后，Unfold 才会把你的消息发送到那里",
  "The pick may not have reached Unfold; open the menu again to see": "这次选择可能没有送达 Unfold，请重新打开菜单查看"
};

// src/mind-display.js
var STREAM_BEATS = 3;
function freshness(s, now) {
  const leaseMs = s.heartbeatMs * STREAM_BEATS;
  const out = { stream: null, agent: null, nextChange: null };
  const next = [];
  if (s.stream !== "open" || s.lastStreamAt == null) {
    out.stream = { state: "lost", label: s.stream === "opening" ? "Mind stream: connecting" : "Mind stream: lost, reconnecting (nothing below is live)" };
  } else if (now - s.lastStreamAt > leaseMs) {
    out.stream = { state: "stale", label: `Mind stream: no word for ${Math.round((now - s.lastStreamAt) / 1e3)} s (stale; nothing below is live)` };
  } else {
    out.stream = { state: "live", label: "Mind stream: live (pushed)" };
    next.push(s.lastStreamAt + leaseMs + 1);
  }
  const link = s.link;
  if (out.stream.state !== "live") out.agent = { state: "unknown", label: "agent: unknown (this panel is not receiving)" };
  else if (!link || link.state !== "attached") out.agent = { state: "down", label: `agent feed: ${link?.state ?? "unknown"}${link?.detail != null ? ` (${link.detail})` : ""}: nothing new is observed` };
  else {
    const last = link.heartbeat?.at ?? link.since;
    const serverNow = now + (s.offsetMs ?? 0);
    if (last == null) out.agent = { state: "unknown", label: "agent feed: attached, no heartbeat yet" };
    else if (serverNow - last > link.lease_ms) out.agent = { state: "stale", label: `agent feed: attached but no heartbeat for ${Math.round((serverNow - last) / 1e3)} s (stale)` };
    else {
      out.agent = { state: "live", label: `agent feed: live (attach ${link.attaches}, heartbeat fresh)` };
      next.push(last + link.lease_ms + 1 - (s.offsetMs ?? 0));
    }
  }
  out.nextChange = next.length ? Math.min(...next) : null;
  return out;
}
function auditLoader(fetchDetail) {
  let token = 0;
  let ctrl = null;
  return {
    select(id, on) {
      const mine = ++token;
      ctrl?.abort();
      const c = new AbortController();
      ctrl = c;
      on({ state: "loading", id });
      let read;
      try {
        read = Promise.resolve(fetchDetail(id, c.signal));
      } catch (e) {
        read = Promise.reject(e);
      }
      read.then((r) => {
        if (mine !== token) return;
        if (!r?.ok) return on({ state: "error", id, error: r?.error ?? "not available" });
        const got = r.body?.row?.id;
        if (got !== id) return on({ state: "error", id, error: `the server answered for ${got ?? "another row"}, not ${id} (Mind restarted, or the row is gone)` });
        on({ state: "ready", id, data: r.body });
      }, (e) => {
        if (mine !== token || e?.name === "AbortError") return;
        on({ state: "error", id, error: e?.message ?? String(e) });
      });
    },
    cancel() {
      token++;
      ctrl?.abort();
      ctrl = null;
    }
  };
}

// src/client/index.jsx
var import_jsx_runtime3 = require("react/jsx-runtime");
var PKG_ID = "@automagik/alex-harness-dsh";
var TAB_IDS = {
  presence: `${PKG_ID}/presence`,
  mind: `${PKG_ID}/mind`,
  trajectory: `${PKG_ID}/trajectory`,
  events: `${PKG_ID}/events`,
  settings: `${PKG_ID}/settings`,
  status: `${PKG_ID}/status`
};
var TAB_KINDS = {
  presence: "alex.presence",
  mind: "alex.mind",
  trajectory: "alex.trajectory",
  events: "alex.events",
  settings: "alex.settings",
  status: "alex.status"
};
var CAPABILITIES_PANEL_ID = "alex.capabilities";
var ROOT_SESSION = "alex-root";
var SESSION_ROUTE = "api/alex-session";
var EVENTS_ROUTE = "api/alex-events";
var PRESENCE_ROUTE = "api/alex-presence";
var MIND_ROUTE = "api/alex-mind";
var SETTINGS_ROUTE = "api/alex-settings";
var CAPABILITIES_ROUTE = "api/alex-capabilities";
var inject = ["slots"];
var ALEX_TABS = [
  { kind: TAB_KINDS.presence, label: "Presence", title: "Alex presence", icon: "M12 4a8 8 0 1 0 0 16a8 8 0 1 0 0-16M9 11h.01M15 11h.01" },
  { kind: TAB_KINDS.mind, label: "Mind", title: "Alex Mind: episodes & audit", icon: "M9 6h11M9 12h11M9 18h11M4 6h.01M4 12h.01M4 18h.01" },
  { kind: TAB_KINDS.trajectory, label: "Trajectory", title: "Alex 5-lane trajectory", icon: "M3 6h6M3 12h12M3 18h18" },
  { kind: TAB_KINDS.events, label: "Events", title: "Alex protocol v2 events", icon: "M3 12h4l3-7 4 14 3-7h4" },
  { kind: TAB_KINDS.settings, label: "Setup", title: "Alex setup & telemetry", icon: "M12 9a3 3 0 1 0 0 6a3 3 0 1 0 0-6M12 2v3M12 19v3M2 12h3M19 12h3M5 5l2 2M17 17l2 2M5 19l2-2M17 7l-2-2" },
  { kind: TAB_KINDS.status, label: "Status", title: "Alex status & model picker", icon: "M12 3a9 9 0 1 0 0 18a9 9 0 1 0 0-18M12 11v5M12 8h.01" }
];
var TabIcon = ({ d }) => /* @__PURE__ */ (0, import_jsx_runtime3.jsx)("svg", { width: "14", height: "14", viewBox: "0 0 24 24", fill: "none", stroke: "currentColor", strokeWidth: "1.8", strokeLinecap: "round", strokeLinejoin: "round", "aria-hidden": "true", children: /* @__PURE__ */ (0, import_jsx_runtime3.jsx)("path", { d }) });
var ALEX_CSS = [
  ".bt-head .alex-tabs,.bt-head .alex-tab-btn,.bt-head [data-alex=trajectory-toggle]{pointer-events:auto}",
  ".alex-tabs{display:inline-flex;align-items:center;gap:2px}",
  ".alex-tabs .alex-tab-btn{display:inline-flex;align-items:center;gap:4px;width:auto;padding:0 7px;font-size:12px}",
  ".alex-tabs[data-compact] .alex-tab-word{display:none}",
  ".alex-tabs[data-compact] .alex-tab-btn{padding:0 5px}",
  ".alex-card{border:1px solid var(--border,#8884);border-radius:8px;padding:10px 12px;margin:8px 0}",
  ".alex-label{font-size:11px;opacity:.7;text-transform:uppercase;letter-spacing:.4px;margin-bottom:6px}",
  ".alex-row{display:flex;justify-content:space-between;gap:10px;font-size:12px;padding:2px 0;border-bottom:1px solid var(--border,#8881)}",
  ".alex-row:last-child{border-bottom:none}",
  ".alex-mono{font-family:var(--font-mono,monospace);word-break:break-all}",
  ".alex-select{background:var(--fill-secondary,#8882);color:inherit;border:1px solid var(--border,#8884);border-radius:6px;padding:4px 8px;font-size:12px}"
].join("\n");
function cleanRoute(r, fallback) {
  return typeof r === "string" && r ? r.replace(/^\//, "").replace(/\/$/, "") : fallback;
}
function makeTabButtons(open) {
  return function AlexHeaderTabs({ bot }) {
    const session = bot?.sessionId ?? bot?.id;
    const ref3 = (0, import_react3.useRef)(null);
    const full = (0, import_react3.useRef)(0);
    const [compact, setCompact] = (0, import_react3.useState)(false);
    (0, import_react3.useLayoutEffect)(() => {
      const el = ref3.current;
      const head = el?.closest(".bt-head");
      if (!el || !head || typeof ResizeObserver === "undefined") return void 0;
      const fit = () => {
        if (!el.hasAttribute("data-compact")) full.current = el.getBoundingClientRect().width;
        const others = [...head.children].filter((c) => c !== el && getComputedStyle(c).position !== "absolute").reduce((w, c) => w + c.getBoundingClientRect().width, 0);
        const side = [...head.children].filter((c) => getComputedStyle(c).position === "absolute").reduce((w, c) => Math.max(w, c.getBoundingClientRect().width), 0);
        setCompact(head.clientWidth < others + full.current + 2 * (side + 16));
      };
      const ro = new ResizeObserver(fit);
      ro.observe(head);
      fit();
      return () => ro.disconnect();
    }, [session]);
    if (session !== ROOT_SESSION) return null;
    return /* @__PURE__ */ (0, import_jsx_runtime3.jsx)("span", { ref: ref3, className: "alex-tabs", "data-alex": "header-tabs", "data-compact": compact || void 0, role: "group", "aria-label": "Alex Harness tabs", children: ALEX_TABS.map((t) => /* @__PURE__ */ (0, import_jsx_runtime3.jsxs)("button", { type: "button", className: "bt-icon-btn alex-tab-btn", "data-alex": `tab-${t.kind}`, title: t.title, "aria-label": `Open ${t.title}`, onClick: () => open(t.kind), children: [
      /* @__PURE__ */ (0, import_jsx_runtime3.jsx)(TabIcon, { d: t.icon }),
      /* @__PURE__ */ (0, import_jsx_runtime3.jsx)("span", { className: "alex-tab-word", children: t.label })
    ] }, t.kind)) });
  };
}
async function apply(ctx) {
  const safeJson = async (url) => {
    try {
      const r = await fetch(url, { cache: "no-store" });
      return r.ok ? await r.json() : null;
    } catch {
      return null;
    }
  };
  const [sessCfg, evCfg, mindCfg, setCfg, capCfg] = await Promise.all([
    safeJson("api/alex-session/config"),
    safeJson("api/alex-events/config"),
    safeJson("api/alex-mind/config"),
    safeJson("api/alex-settings/config"),
    safeJson("api/alex-capabilities/config")
  ]);
  if (sessCfg?.sessionId) ROOT_SESSION = sessCfg.sessionId;
  SESSION_ROUTE = cleanRoute(sessCfg?.route, SESSION_ROUTE);
  EVENTS_ROUTE = cleanRoute(evCfg?.route, EVENTS_ROUTE);
  PRESENCE_ROUTE = cleanRoute(evCfg?.presenceRoute, PRESENCE_ROUTE);
  MIND_ROUTE = cleanRoute(mindCfg?.route, MIND_ROUTE);
  SETTINGS_ROUTE = cleanRoute(setCfg?.route, SETTINGS_ROUTE);
  CAPABILITIES_ROUTE = cleanRoute(capCfg?.route, CAPABILITIES_ROUTE);
  ctx.effect(() => {
    const el = document.createElement("style");
    el.id = "alex-harness-styles";
    el.textContent = `${BASE_CSS}
${ALEX_CSS}`;
    document.head.append(el);
    return () => el.remove();
  }, "alex-harness: styles");
  if (sessCfg?.standalone === true) {
    ctx.inject(["uiWorkspace"], (sctx) => {
      sctx.effect(() => {
        let tries = 0;
        let timer = null;
        const attempt = () => {
          try {
            sctx.uiWorkspace.openSession(ROOT_SESSION);
            return;
          } catch {
          }
          if (++tries < 60) timer = setTimeout(attempt, 250);
        };
        timer = setTimeout(attempt, 0);
        return () => clearTimeout(timer);
      }, "alex-harness: open standalone root session");
    });
  }
  ctx.effect(() => ctx.slots.inject("main", () => ctx.slots.register(
    { name: "main", key: CAPABILITIES_PANEL_ID },
    guarded("alex-capabilities", CapabilitiesPanel)
  )), "alex-harness: capabilities panel");
  ctx.effect(() => ctx.slots.inject("sidebar.panellist", () => ctx.slots.register(
    { name: "sidebar.panellist", id: CAPABILITIES_PANEL_ID, order: 50, label: () => "Alex capabilities" },
    CapabilitiesIcon
  )), "alex-harness: capabilities sidebar entry");
  const TrajectoryTabBody = () => /* @__PURE__ */ (0, import_jsx_runtime3.jsx)(TrajectoryBody, { mindRoute: MIND_ROUTE, rootSession: ROOT_SESSION });
  const tabDefs = [
    { id: TAB_IDS.presence, kind: TAB_KINDS.presence, order: 90, title: "Alex", desc: "Live Alex presence", Body: PresenceBody },
    { id: TAB_IDS.mind, kind: TAB_KINDS.mind, order: 91, title: "Mind", desc: "Alex episodes and audit trail", Body: MindBody },
    { id: TAB_IDS.trajectory, kind: TAB_KINDS.trajectory, order: 92, title: "Trajectory", desc: "Alex 5-lane real-time trajectory ledger & timing overview", Body: TrajectoryTabBody },
    { id: TAB_IDS.events, kind: TAB_KINDS.events, order: 93, title: "Events", desc: "Alex protocol v2 live events", Body: EventsBody },
    { id: TAB_IDS.settings, kind: TAB_KINDS.settings, order: 94, title: "Setup", desc: "Alex runtime, auth & TTFT/cache telemetry", Body: SettingsBody },
    { id: TAB_IDS.status, kind: TAB_KINDS.status, order: 95, title: "Status", desc: "Alex model switcher & adapter link", Body: StatusBody }
  ];
  ctx.effect(() => ctx.slots.inject("conversation.view", () => ctx.slots.register(
    { name: "conversation.view", id: "alex-trajectory", order: 5, label: () => "Alex Trajectory" },
    guarded("alex-trajectory", ({ sessionId }) => /* @__PURE__ */ (0, import_jsx_runtime3.jsx)(TrajectoryBody, { mindRoute: MIND_ROUTE, sessionId: sessionId ?? null, rootSession: ROOT_SESSION }))
  )), "alex-harness: trajectory conversation view");
  for (const t of tabDefs) {
    ctx.effect(() => ctx.slots.inject("sidebar.right.pane.tab", () => ctx.slots.register(
      { name: "sidebar.right.pane.tab", key: t.id },
      guarded(t.kind, t.Body)
    )), `alex-harness: body ${t.kind}`);
    ctx.effect(() => ctx.slots.inject("sidebar.right.pane.tab.title", () => ctx.slots.register(
      { name: "sidebar.right.pane.tab.title", key: t.id },
      ({ useTabInfo }) => /* @__PURE__ */ (0, import_jsx_runtime3.jsx)("span", { children: useTabInfo().tab.title })
    )), `alex-harness: title ${t.kind}`);
  }
  ctx.inject(["sidebarRightTabs", "sidebarRight"], (scope) => {
    for (const t of tabDefs) {
      scope.effect(() => scope.sidebarRightTabs.register({
        id: t.id,
        kind: t.kind,
        priority: "extension",
        title: () => t.title,
        guide: [{ id: t.kind, order: t.order, title: () => `Alex ${t.title}`, description: () => t.desc }]
      }), `alex-harness: tab type ${t.kind}`);
    }
    const allKinds = new Set(Object.values(TAB_KINDS));
    scope.effect(() => () => {
      for (const tab of scope.sidebarRight.openTabs.getSnapshot()) {
        if (!allKinds.has(tab.kind)) continue;
        try {
          scope.sidebarRight.closeIn(tab.sessionId, tab.tabId);
        } catch {
        }
      }
    }, "alex-harness: close open tabs on unload");
    let omni = null;
    try {
      const id = ["@automagik", "bots-dsh", "client"].join("/");
      omni = (typeof require === "function" ? require(id) : null)?.omni ?? null;
    } catch {
    }
    if (typeof omni?.addStrings === "function") scope.effect(() => omni.addStrings(ANSWER_WITH_ZH), "alex-harness: menu strings");
    if (omni?.headerButtons !== void 0) {
      scope.effect(() => omni.headerButtons.register({
        id: "alex-tabs",
        order: 40,
        Component: makeTabButtons((kind) => {
          scope.sidebarRight.openTabIn(ROOT_SESSION, kind);
          if (scope.sidebarRight.isExpanded?.() === false) scope.sidebarRight.toggleExpanded?.();
        })
      }), "alex-harness: Bot header tab buttons");
    }
  });
}
function ModelPicker({ onPicked }) {
  const [data, setData] = (0, import_react3.useState)(null);
  const [busy, setBusy] = (0, import_react3.useState)(false);
  const [err, setErr] = (0, import_react3.useState)(null);
  const load = (0, import_react3.useCallback)(async () => {
    try {
      const r = await fetch(`${SESSION_ROUTE}/answer-with`, { cache: "no-store" });
      if (r.ok) {
        setData(await r.json());
        setErr(null);
      }
    } catch (e) {
      setErr(String(e?.message ?? e));
    }
  }, []);
  (0, import_react3.useEffect)(() => {
    void load();
  }, [load]);
  const pick = async (payload) => {
    setBusy(true);
    setErr(null);
    try {
      const r = await fetch(`${SESSION_ROUTE}/answer-with`, {
        method: "POST",
        headers: { "content-type": "application/json" },
        body: JSON.stringify(payload)
      });
      const json = await r.json();
      if (!r.ok || json.ok === false) throw new Error(json.error ?? `HTTP ${r.status}`);
      await load();
      onPicked?.();
    } catch (e) {
      setErr(String(e?.message ?? e));
    } finally {
      setBusy(false);
    }
  };
  const menu = data?.menu;
  const entries = menu?.entries ?? [];
  const current = entries.find((e) => e.current) ?? entries[0];
  const levels = current?.levels ?? [];
  if (!entries.length) {
    return /* @__PURE__ */ (0, import_jsx_runtime3.jsxs)("div", { className: "alex-card", children: [
      /* @__PURE__ */ (0, import_jsx_runtime3.jsx)("div", { className: "alex-label", children: "Model & Thinking" }),
      /* @__PURE__ */ (0, import_jsx_runtime3.jsx)("div", { style: { fontSize: 12, opacity: 0.7 }, children: menu?.error ?? "Connecting to Alex daemon…" })
    ] });
  }
  return /* @__PURE__ */ (0, import_jsx_runtime3.jsxs)("div", { className: "alex-card", "data-alex": "model-picker", children: [
    /* @__PURE__ */ (0, import_jsx_runtime3.jsx)("div", { className: "alex-label", children: "Model & Thinking (live switch)" }),
    /* @__PURE__ */ (0, import_jsx_runtime3.jsxs)("div", { style: { display: "flex", gap: 8, flexWrap: "wrap", alignItems: "center" }, children: [
      /* @__PURE__ */ (0, import_jsx_runtime3.jsx)("select", { className: "alex-select", disabled: busy, value: current?.id ?? "", onChange: (e) => void pick({ id: e.target.value }), children: entries.map((entry) => /* @__PURE__ */ (0, import_jsx_runtime3.jsxs)("option", { value: entry.id, children: [
        entry.label,
        " (",
        entry.id,
        ")"
      ] }, entry.id)) }),
      levels.length > 0 && /* @__PURE__ */ (0, import_jsx_runtime3.jsx)("select", { className: "alex-select", disabled: busy, value: menu?.level ?? levels[0]?.id ?? "", onChange: (e) => void pick({ effort: e.target.value }), children: levels.map((l) => /* @__PURE__ */ (0, import_jsx_runtime3.jsxs)("option", { value: l.id, children: [
        "Thinking: ",
        l.name
      ] }, l.id)) })
    ] }),
    (err || menu?.error) && /* @__PURE__ */ (0, import_jsx_runtime3.jsx)("div", { style: { marginTop: 6, fontSize: 12, color: "var(--danger,#c33)" }, children: err ?? menu.error })
  ] });
}
function StatusBody() {
  const [s, setS] = (0, import_react3.useState)(null);
  const [err, setErr] = (0, import_react3.useState)(null);
  const load = (0, import_react3.useCallback)(async () => {
    try {
      const r = await fetch(`${SESSION_ROUTE}/status`, { cache: "no-store" });
      if (!r.ok) throw new Error(`HTTP ${r.status}`);
      setS(await r.json());
      setErr(null);
    } catch (e) {
      setErr(String(e?.message ?? e));
    }
  }, []);
  (0, import_react3.useEffect)(() => {
    void load();
  }, [load]);
  const link = s?.session?.adapter_link;
  const agent = s?.owner?.agent;
  const tel = s?.owner?.telemetry;
  return /* @__PURE__ */ (0, import_jsx_runtime3.jsxs)("div", { "data-alex": "status", style: { padding: 10, fontSize: 13, overflow: "auto", height: "100%" }, children: [
    /* @__PURE__ */ (0, import_jsx_runtime3.jsx)("div", { style: { display: "flex", gap: 8, marginBottom: 6 }, children: /* @__PURE__ */ (0, import_jsx_runtime3.jsx)("button", { type: "button", onClick: () => void load(), children: "Refresh" }) }),
    err && /* @__PURE__ */ (0, import_jsx_runtime3.jsxs)("div", { style: { color: "var(--danger,#c33)", marginBottom: 6 }, children: [
      "Status error: ",
      err
    ] }),
    /* @__PURE__ */ (0, import_jsx_runtime3.jsx)(ModelPicker, { onPicked: () => void load() }),
    /* @__PURE__ */ (0, import_jsx_runtime3.jsxs)("div", { className: "alex-card", children: [
      /* @__PURE__ */ (0, import_jsx_runtime3.jsx)("div", { className: "alex-label", children: "Alex Daemon Link" }),
      /* @__PURE__ */ (0, import_jsx_runtime3.jsxs)("div", { className: "alex-row", children: [
        /* @__PURE__ */ (0, import_jsx_runtime3.jsx)("span", { children: "Observer" }),
        /* @__PURE__ */ (0, import_jsx_runtime3.jsx)("span", { className: "alex-mono", children: link?.state ?? "—" })
      ] }),
      /* @__PURE__ */ (0, import_jsx_runtime3.jsxs)("div", { className: "alex-row", children: [
        /* @__PURE__ */ (0, import_jsx_runtime3.jsx)("span", { children: "Model" }),
        /* @__PURE__ */ (0, import_jsx_runtime3.jsxs)("span", { className: "alex-mono", children: [
          agent?.model ?? "—",
          " (",
          agent?.thinking ?? "—",
          ")"
        ] })
      ] }),
      /* @__PURE__ */ (0, import_jsx_runtime3.jsxs)("div", { className: "alex-row", children: [
        /* @__PURE__ */ (0, import_jsx_runtime3.jsx)("span", { children: "Signed in" }),
        /* @__PURE__ */ (0, import_jsx_runtime3.jsx)("span", { className: "alex-mono", children: agent ? agent.authenticated ? `yes (${agent.auth_source})` : "no — run `alex login`" : "—" })
      ] }),
      /* @__PURE__ */ (0, import_jsx_runtime3.jsxs)("div", { className: "alex-row", children: [
        /* @__PURE__ */ (0, import_jsx_runtime3.jsx)("span", { children: "Session" }),
        /* @__PURE__ */ (0, import_jsx_runtime3.jsx)("span", { className: "alex-mono", children: link?.session_id ?? agent?.session_id ?? "—" })
      ] }),
      /* @__PURE__ */ (0, import_jsx_runtime3.jsxs)("div", { className: "alex-row", children: [
        /* @__PURE__ */ (0, import_jsx_runtime3.jsx)("span", { children: "Turns" }),
        /* @__PURE__ */ (0, import_jsx_runtime3.jsx)("span", { className: "alex-mono", children: tel?.turns ?? 0 })
      ] }),
      /* @__PURE__ */ (0, import_jsx_runtime3.jsxs)("div", { className: "alex-row", children: [
        /* @__PURE__ */ (0, import_jsx_runtime3.jsx)("span", { children: "Last TTFT / speed" }),
        /* @__PURE__ */ (0, import_jsx_runtime3.jsxs)("span", { className: "alex-mono", children: [
          tel?.last_ttft_ms != null ? `${tel.last_ttft_ms} ms` : "—",
          " · ",
          tel?.last_decode_tok_s > 0 ? `${Number(tel.last_decode_tok_s).toFixed(1)} tok/s` : "—"
        ] })
      ] })
    ] })
  ] });
}
function SettingsBody() {
  const [snap, setSnap] = (0, import_react3.useState)(null);
  const [stream, setStream] = (0, import_react3.useState)("opening");
  const refresh = (0, import_react3.useCallback)(async () => {
    try {
      const r = await fetch(SETTINGS_ROUTE, { cache: "no-store" });
      if (r.ok) setSnap(await r.json());
    } catch {
    }
  }, []);
  (0, import_react3.useEffect)(() => {
    const es = new EventSource(new URL(`${SETTINGS_ROUTE}/stream`, document.baseURI));
    es.addEventListener("settings", (e) => setSnap(JSON.parse(e.data)));
    es.onopen = () => setStream("live");
    es.onerror = () => setStream("reconnecting");
    return () => es.close();
  }, []);
  return /* @__PURE__ */ (0, import_jsx_runtime3.jsxs)("div", { "data-alex": "settings", style: { padding: 10, fontSize: 13, overflow: "auto", height: "100%" }, children: [
    /* @__PURE__ */ (0, import_jsx_runtime3.jsxs)("div", { style: { display: "flex", justifyContent: "space-between", alignItems: "center", marginBottom: 6 }, children: [
      /* @__PURE__ */ (0, import_jsx_runtime3.jsxs)("span", { style: { fontSize: 12, opacity: 0.7, display: "inline-flex", alignItems: "center", gap: 6 }, children: [
        /* @__PURE__ */ (0, import_jsx_runtime3.jsx)(Dot, { tone: stream === "live" ? "ok" : "warn", pulse: stream === "live" }),
        "stream: ",
        stream
      ] }),
      /* @__PURE__ */ (0, import_jsx_runtime3.jsx)("button", { type: "button", onClick: () => void refresh(), children: "Refresh" })
    ] }),
    /* @__PURE__ */ (0, import_jsx_runtime3.jsx)(ModelPicker, { onPicked: () => void refresh() }),
    snap?.host_error && /* @__PURE__ */ (0, import_jsx_runtime3.jsx)("div", { className: "alex-card", style: { color: "var(--danger,#c33)" }, children: snap.host_error }),
    (snap?.sections ?? []).map((sec) => /* @__PURE__ */ (0, import_jsx_runtime3.jsxs)("div", { className: "alex-card", children: [
      /* @__PURE__ */ (0, import_jsx_runtime3.jsx)("div", { className: "alex-label", children: sec.title }),
      sec.rows.map((r) => /* @__PURE__ */ (0, import_jsx_runtime3.jsxs)("div", { className: "alex-row", children: [
        /* @__PURE__ */ (0, import_jsx_runtime3.jsx)("span", { style: { opacity: 0.75 }, children: r.label }),
        /* @__PURE__ */ (0, import_jsx_runtime3.jsx)("span", { className: "alex-mono", children: r.value === null || r.value === void 0 ? "—" : String(r.value) })
      ] }, r.id))
    ] }, sec.id))
  ] });
}
var eventsInit = { rows: [], link: null, stream: "opening", dropped: 0 };
function eventsReduce(s, { event, data }) {
  switch (event) {
    case "open":
      return { ...s, stream: "open" };
    case "error":
      return { ...s, stream: "reconnecting" };
    case "snapshot":
      return { ...s, rows: data.rows ?? [], link: data.link ?? null, dropped: data.dropped ?? 0 };
    case "added":
      return { ...s, rows: [...s.rows, data].slice(-300) };
    case "updated":
      return { ...s, rows: s.rows.map((r) => r.key === data.key ? { ...r, ...data } : r) };
    case "evicted":
      return { ...s, rows: s.rows.filter((r) => r.key !== data.key), dropped: s.dropped + 1 };
    case "link":
      return { ...s, link: data };
    default:
      return s;
  }
}
function fmtClockS(v) {
  const ms = typeof v === "number" ? v : typeof v?.at === "number" ? v.at : null;
  return Number.isFinite(ms) ? clockS(ms) : "";
}
function EventsBody() {
  const [s, dispatch] = (0, import_react3.useReducer)(eventsReduce, eventsInit);
  (0, import_react3.useEffect)(() => {
    const es = new EventSource(new URL(`${EVENTS_ROUTE}/stream`, document.baseURI));
    for (const ev of ["snapshot", "added", "updated", "evicted", "link"]) {
      es.addEventListener(ev, (e) => dispatch({ event: ev, data: JSON.parse(e.data) }));
    }
    es.onopen = () => dispatch({ event: "open" });
    es.onerror = () => dispatch({ event: "error" });
    return () => es.close();
  }, []);
  return /* @__PURE__ */ (0, import_jsx_runtime3.jsxs)("div", { "data-alex": "events", style: { padding: 10, fontSize: 12, overflow: "auto", height: "100%" }, children: [
    /* @__PURE__ */ (0, import_jsx_runtime3.jsxs)("div", { style: { marginBottom: 8, opacity: 0.75, display: "inline-flex", alignItems: "center", gap: 6 }, children: [
      /* @__PURE__ */ (0, import_jsx_runtime3.jsx)(Dot, { tone: s.link?.state === "attached" ? "ok" : "warn", pulse: s.link?.state === "attached" }),
      s.link?.state ?? "connecting",
      " · ",
      s.rows.length,
      " events (",
      s.stream,
      ")"
    ] }),
    [...s.rows].reverse().slice(0, 200).map((row) => /* @__PURE__ */ (0, import_jsx_runtime3.jsxs)("div", { style: { padding: "4px 0", borderBottom: "1px solid var(--border,#8881)" }, children: [
      /* @__PURE__ */ (0, import_jsx_runtime3.jsxs)("div", { style: { display: "flex", justifyContent: "space-between", gap: 6 }, children: [
        /* @__PURE__ */ (0, import_jsx_runtime3.jsx)("strong", { children: row.name ?? row.wire }),
        /* @__PURE__ */ (0, import_jsx_runtime3.jsx)("span", { style: { opacity: 0.6 }, children: fmtClockS(row.observed) })
      ] }),
      row.summary && /* @__PURE__ */ (0, import_jsx_runtime3.jsx)("div", { className: "alex-mono", style: { opacity: 0.85 }, children: redactText(row.summary) })
    ] }, row.key ?? row.id))
  ] });
}
function PresenceBody() {
  const canvasRef = (0, import_react3.useRef)(null);
  const rendererRef = (0, import_react3.useRef)(null);
  const [pres, setPres] = (0, import_react3.useState)(null);
  const [stream, setStream] = (0, import_react3.useState)("opening");
  (0, import_react3.useEffect)(() => {
    const es = new EventSource(new URL(`${PRESENCE_ROUTE}/stream`, document.baseURI));
    es.addEventListener("presence", (e) => setPres(JSON.parse(e.data)));
    es.onopen = () => setStream("live");
    es.onerror = () => setStream("reconnecting");
    return () => es.close();
  }, []);
  (0, import_react3.useEffect)(() => {
    const canvas = canvasRef.current;
    if (!canvas) return void 0;
    const reducedMotion = typeof matchMedia === "function" && matchMedia("(prefers-reduced-motion: reduce)").matches;
    const renderer = dustRenderer(canvas, { reducedMotion, grains: grainBudget(220, 220) });
    rendererRef.current = renderer;
    return () => {
      rendererRef.current = null;
      renderer.dispose();
    };
  }, []);
  (0, import_react3.useEffect)(() => {
    rendererRef.current?.draw(sceneFor(pres, null));
  }, [pres]);
  const words = presenceWords(pres, null);
  const facts = presenceFacts(pres, null);
  return /* @__PURE__ */ (0, import_jsx_runtime3.jsxs)("div", { "data-alex": "presence", className: "alex-ui", style: { padding: 12, display: "flex", flexDirection: "column", alignItems: "center", gap: 10 }, children: [
    /* @__PURE__ */ (0, import_jsx_runtime3.jsx)("canvas", { ref: canvasRef, width: 220, height: 220, style: { width: 220, height: 220, borderRadius: 110, background: "radial-gradient(circle, #181326 0%, #0d0a16 100%)" } }),
    /* @__PURE__ */ (0, import_jsx_runtime3.jsx)("div", { style: { fontWeight: 600, fontSize: 14 }, children: "Alex Harness" }),
    /* @__PURE__ */ (0, import_jsx_runtime3.jsx)("div", { style: { fontSize: 12, opacity: 0.75 }, children: words?.line ?? `stream: ${stream}` }),
    facts.length > 0 && /* @__PURE__ */ (0, import_jsx_runtime3.jsx)("div", { className: "alex-card", style: { width: "100%" }, children: facts.map(([label, value], idx) => /* @__PURE__ */ (0, import_jsx_runtime3.jsxs)("div", { className: "alex-row", children: [
      /* @__PURE__ */ (0, import_jsx_runtime3.jsx)("span", { children: label }),
      /* @__PURE__ */ (0, import_jsx_runtime3.jsx)("span", { className: "alex-mono", children: value })
    ] }, idx)) })
  ] });
}
var mindInit = { rows: [], episodes: {}, link: null, stream: "opening", lastStreamAt: null, heartbeatMs: 5e3, offsetMs: 0 };
function mindReduce(s, { event, data, at: at2 }) {
  switch (event) {
    case "open":
      return { ...s, stream: "open", lastStreamAt: at2 };
    case "error":
      return { ...s, stream: "reconnecting" };
    case "snapshot":
      return {
        ...s,
        rows: data.rows ?? [],
        episodes: Object.fromEntries((data.episodes ?? []).map((e) => [e.id, e])),
        link: data.link ?? null,
        heartbeatMs: data.heartbeat_ms ?? s.heartbeatMs,
        offsetMs: typeof data.at === "number" ? data.at - at2 : s.offsetMs,
        stream: "open",
        lastStreamAt: at2
      };
    case "heartbeat-mind":
      return {
        ...s,
        link: data.link ?? s.link,
        offsetMs: typeof data.at === "number" ? data.at - at2 : s.offsetMs,
        lastStreamAt: at2
      };
    case "row":
      return { ...s, rows: [...s.rows, data].slice(-300), lastStreamAt: at2 };
    case "row-updated":
      return { ...s, rows: s.rows.map((r) => r.id === data.id ? data : r), lastStreamAt: at2 };
    case "episode":
      return { ...s, episodes: { ...s.episodes, [data.id]: data }, lastStreamAt: at2 };
    case "link":
      return { ...s, link: data, lastStreamAt: at2 };
    default:
      return s;
  }
}
function MindBody() {
  const [s, dispatch] = (0, import_react3.useReducer)(mindReduce, mindInit);
  const [selected, setSelected] = (0, import_react3.useState)(null);
  const [audit, setAudit] = (0, import_react3.useState)(null);
  const loader = (0, import_react3.useMemo)(() => auditLoader(async (id, signal) => {
    const r = await fetch(`${MIND_ROUTE}/event/${encodeURIComponent(id)}`, { signal, cache: "no-store" });
    if (!r.ok) return { ok: false, error: `HTTP ${r.status}` };
    return { ok: true, body: await r.json() };
  }), []);
  (0, import_react3.useEffect)(() => () => loader.cancel(), [loader]);
  (0, import_react3.useEffect)(() => {
    const es = new EventSource(new URL(`${MIND_ROUTE}/stream`, document.baseURI));
    for (const ev of ["snapshot", "row", "row-updated", "episode", "link", "heartbeat-mind"]) {
      es.addEventListener(ev, (e) => dispatch({ event: ev, data: JSON.parse(e.data), at: Date.now() }));
    }
    es.onopen = () => dispatch({ event: "open", at: Date.now() });
    es.onerror = () => dispatch({ event: "error", at: Date.now() });
    return () => es.close();
  }, []);
  const grouped = (0, import_react3.useMemo)(() => moments(s.rows, s.episodes), [s.rows, s.episodes]);
  const now = useNow(5e3);
  const fresh = freshness({ stream: s.stream, lastStreamAt: s.lastStreamAt, heartbeatMs: s.heartbeatMs, offsetMs: s.offsetMs, link: s.link }, now);
  const line2 = nowLine(grouped, fresh, now + s.offsetMs);
  const openDetail = (id) => {
    setSelected(id);
    loader.select(id, setAudit);
  };
  return /* @__PURE__ */ (0, import_jsx_runtime3.jsxs)("div", { "data-alex": "mind", className: "alex-ui", style: { padding: 10, fontSize: 12, overflow: "auto", height: "100%" }, children: [
    /* @__PURE__ */ (0, import_jsx_runtime3.jsxs)("div", { style: { marginBottom: 8, opacity: 0.75, display: "inline-flex", alignItems: "center", gap: 6 }, children: [
      /* @__PURE__ */ (0, import_jsx_runtime3.jsx)(Dot, { tone: line2.tone === "accent" ? "accent" : line2.tone === "warn" ? "warn" : s.stream === "open" ? "ok" : "warn", pulse: Boolean(line2.pulse) }),
      line2.text || `Alex Mind (${s.rows.length} rows)`
    ] }),
    [...s.rows].reverse().slice(0, 150).map((row) => /* @__PURE__ */ (0, import_jsx_runtime3.jsx)("div", { onClick: () => openDetail(row.id), style: { padding: "5px 4px", cursor: "pointer", borderBottom: "1px solid var(--border,#8881)", background: selected === row.id ? "var(--fill-secondary,#8882)" : "transparent" }, children: /* @__PURE__ */ (0, import_jsx_runtime3.jsxs)("div", { style: { display: "flex", justifyContent: "space-between", gap: 6 }, children: [
      /* @__PURE__ */ (0, import_jsx_runtime3.jsx)("span", { children: redactText(row.sentence ?? captionOf(row) ?? row.kind) }),
      /* @__PURE__ */ (0, import_jsx_runtime3.jsx)("span", { style: { opacity: 0.55 }, children: Number.isFinite(row.observed_at) ? clock(row.observed_at) : "" })
    ] }) }, row.id)),
    audit && /* @__PURE__ */ (0, import_jsx_runtime3.jsxs)("div", { className: "alex-card", children: [
      /* @__PURE__ */ (0, import_jsx_runtime3.jsxs)("div", { className: "alex-label", children: [
        "Audit Record (",
        selected,
        ") — ",
        audit.state
      ] }),
      audit.state === "error" ? /* @__PURE__ */ (0, import_jsx_runtime3.jsx)("div", { style: { color: "var(--danger,#c33)" }, children: audit.error }) : audit.state === "ready" ? /* @__PURE__ */ (0, import_jsx_runtime3.jsx)("pre", { className: "alex-mono", style: { fontSize: 11, whiteSpace: "pre-wrap", margin: 0 }, children: JSON.stringify(audit.data, null, 2) }) : /* @__PURE__ */ (0, import_jsx_runtime3.jsx)("div", { style: { opacity: 0.7 }, children: "Loading…" })
    ] })
  ] });
}
function CapabilitiesIcon({ size = 16 }) {
  return /* @__PURE__ */ (0, import_jsx_runtime3.jsxs)("svg", { width: size, height: size, viewBox: "0 0 16 16", fill: "none", stroke: "currentColor", strokeWidth: "1.4", "aria-hidden": "true", children: [
    /* @__PURE__ */ (0, import_jsx_runtime3.jsx)("rect", { x: "2", y: "2", width: "5", height: "5", rx: "1" }),
    /* @__PURE__ */ (0, import_jsx_runtime3.jsx)("rect", { x: "9", y: "2", width: "5", height: "5", rx: "1" }),
    /* @__PURE__ */ (0, import_jsx_runtime3.jsx)("rect", { x: "2", y: "9", width: "5", height: "5", rx: "1" }),
    /* @__PURE__ */ (0, import_jsx_runtime3.jsx)("path", { d: "M9.5 11.5l1.5 1.5 3-3" })
  ] });
}
function CapabilitiesPanel() {
  const [map, setMap] = (0, import_react3.useState)(null);
  (0, import_react3.useEffect)(() => {
    const es = new EventSource(new URL(`${CAPABILITIES_ROUTE}/stream`, document.baseURI));
    es.addEventListener("map", (e) => setMap(JSON.parse(e.data)));
    return () => es.close();
  }, []);
  return /* @__PURE__ */ (0, import_jsx_runtime3.jsxs)("div", { "data-alex": "capabilities", style: { height: "100%", overflow: "auto", padding: "20px 24px", fontSize: 13 }, children: [
    /* @__PURE__ */ (0, import_jsx_runtime3.jsx)("h1", { style: { fontSize: 20, margin: "0 0 6px" }, children: "Alex Harness Capabilities" }),
    /* @__PURE__ */ (0, import_jsx_runtime3.jsx)("div", { style: { opacity: 0.7, marginBottom: 14 }, children: "Computed strictly from measured alex-bench scorecards and registry definitions." }),
    !map ? /* @__PURE__ */ (0, import_jsx_runtime3.jsx)("div", { children: "Loading capability map…" }) : /* @__PURE__ */ (0, import_jsx_runtime3.jsxs)("div", { className: "alex-card", children: [
      /* @__PURE__ */ (0, import_jsx_runtime3.jsxs)("div", { className: "alex-row", children: [
        /* @__PURE__ */ (0, import_jsx_runtime3.jsx)("span", { children: "Latest run" }),
        /* @__PURE__ */ (0, import_jsx_runtime3.jsx)("span", { className: "alex-mono", children: map.latest_run ?? "none yet" })
      ] }),
      /* @__PURE__ */ (0, import_jsx_runtime3.jsxs)("div", { className: "alex-row", children: [
        /* @__PURE__ */ (0, import_jsx_runtime3.jsx)("span", { children: "Runs indexed" }),
        /* @__PURE__ */ (0, import_jsx_runtime3.jsx)("span", { className: "alex-mono", children: map.runs ?? 0 })
      ] }),
      /* @__PURE__ */ (0, import_jsx_runtime3.jsxs)("div", { className: "alex-row", children: [
        /* @__PURE__ */ (0, import_jsx_runtime3.jsx)("span", { children: "Entries" }),
        /* @__PURE__ */ (0, import_jsx_runtime3.jsx)("span", { className: "alex-mono", children: (map.entries ?? []).length })
      ] })
    ] })
  ] });
}
return Object.defineProperty({ ...module.exports }, Symbol.toStringTag, { value: 'Module' })
  },
})
