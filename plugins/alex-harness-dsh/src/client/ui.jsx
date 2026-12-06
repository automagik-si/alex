// The look shared by every Alex Harness sidebar tab (presence, Mind, Trajectory, settings, events).
import { Component, useEffect, useId, useState } from 'react'

export const BASE_CSS = `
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
`

/** One <style id> in <head> per tab family; a hot swap replaces its text instead of adding another. */
export function useStyle(id, css) {
  useEffect(() => {
    if (typeof document === 'undefined' || !document.head) return
    let el = document.getElementById(id)
    if (!el) {
      el = document.createElement('style')
      el.id = id
      document.head.append(el)
    }
    if (el.textContent !== css) el.textContent = css
  }, [id, css])
}

const store = {
  get(key) {
    try { return globalThis.localStorage?.getItem(`alex-ui:${key}`) ?? null } catch { return null }
  },
  set(key, value) {
    try { globalThis.localStorage?.setItem(`alex-ui:${key}`, value) } catch {}
  },
}

/** A small piece of per-viewer UI state (which folds are open, a chosen view) that survives reloads. */
export function useRemembered(key, initial) {
  const [value, setValue] = useState(() => {
    const raw = store.get(key)
    if (raw === null) return initial
    try { return JSON.parse(raw) } catch { return initial }
  })
  const set = (next) => {
    setValue((prev) => {
      const v = typeof next === 'function' ? next(prev) : next
      store.set(key, JSON.stringify(v))
      return v
    })
  }
  return [value, set]
}

const Chevron = () => (
  <svg className="alex-chev" viewBox="0 0 12 12" aria-hidden="true"><path d="M4.5 2.5 8 6l-3.5 3.5" fill="none" stroke="currentColor" strokeWidth="1.5" strokeLinecap="round" strokeLinejoin="round" /></svg>
)

/** A remembered disclosure: a plain summary line, the rest only on request. */
export function Fold({ id, summary, children, defaultOpen = false, className = '', ...rest }) {
  const [open, setOpen] = useRemembered(`fold:${id}`, defaultOpen)
  const bodyId = useId()
  return (
    <section className={`alex-fold ${className}`} data-open={open} {...rest}>
      <button type="button" className="alex-fold-head" aria-expanded={open} aria-controls={bodyId} onClick={() => setOpen((o) => !o)}>
        <Chevron />
        <span>{summary}</span>
      </button>
      <div className="alex-fold-body" id={bodyId} data-open={open}>
        <div><div className="alex-fold-inner">{open ? children : null}</div></div>
      </div>
    </section>
  )
}

/** A tab body that throws renders one calm line (and logs the error) instead of an empty pane. */
export class Boundary extends Component {
  constructor(props) {
    super(props)
    this.state = { error: null }
  }
  static getDerivedStateFromError(error) {
    return { error }
  }
  componentDidCatch(error) {
    console.error(`[${this.props.name ?? 'alex'}] the tab failed to draw`, error)
  }
  render() {
    if (!this.state.error) return this.props.children
    return (
      <div className="alex-ui"><div className="alex-crash" role="alert">This tab hit a problem and stopped drawing. Reopen it to try again.</div></div>
    )
  }
}

/** Wrap a tab body component so a crash in it is contained. */
export function guarded(name, Body) {
  const Guarded = (props) => <Boundary name={name}><Body {...props} /></Boundary>
  Guarded.displayName = `Guarded(${name})`
  return Guarded
}

/** A wall clock that ticks every `ms` while the page is visible (for relative times). */
export function useNow(ms = 1000) {
  const [now, setNow] = useState(() => Date.now())
  useEffect(() => {
    let t = null
    const run = () => {
      clearInterval(t)
      if (document.visibilityState === 'hidden') return
      setNow(Date.now())
      t = setInterval(() => setNow(Date.now()), ms)
    }
    run()
    document.addEventListener('visibilitychange', run)
    return () => {
      clearInterval(t)
      document.removeEventListener('visibilitychange', run)
    }
  }, [ms])
  return now
}

/** "just now", "12 s ago", "4 min ago", then the clock time. */
export function ago(at, now) {
  if (!Number.isFinite(at)) return 'unknown'
  const s = Math.max(0, Math.round((now - at) / 1000))
  if (s < 5) return 'just now'
  if (s < 60) return `${s} s ago`
  const m = Math.round(s / 60)
  if (m < 60) return `${m} min ago`
  return `at ${clock(at)}`
}

export const clock = (at) => new Date(at).toLocaleTimeString([], { hour: '2-digit', minute: '2-digit' })
export const clockS = (at) => new Date(at).toLocaleTimeString([], { hour: '2-digit', minute: '2-digit', second: '2-digit' })

export const Dot = ({ tone = 'neutral', pulse = false, label }) => (
  <span className="alex-dot" data-tone={tone} data-pulse={pulse} role={label ? 'img' : undefined} aria-label={label} aria-hidden={label ? undefined : true} />
)
