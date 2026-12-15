import { useCallback, useEffect, useRef, useState, type FormEvent } from 'react';
import { Terminal } from '@xterm/xterm';
import { FitAddon } from '@xterm/addon-fit';
import '@xterm/xterm/css/xterm.css';
import {
  completeAgentOAuthRelay,
  parseLoopbackOAuthParams,
  registerAgentOAuthRelay,
  type CodingAgentId,
} from '../lib/identityApi';
import { CloseIcon } from './icons';

interface TerminalPaneProps {
  /** Job ID or Alex-owned terminal ID for `WSS /_alex/jobs/terminal/:id`. */
  targetId: string;
  title: string;
  authMode?: boolean;
  /** Strictly read-only observe mode (RFC 0008 diagnostic workers): hides Take Over and blocks stdin. */
  observeOnly?: boolean;
  /** Render inside a compact rounded diagnostic card instead of a full split-drawer column. */
  embedded?: boolean;
  agentId?: CodingAgentId;
  csrfToken?: string;
  onOpenSplit?: () => void;
  onClose?: () => void;
}

type ConnState = 'connecting' | 'attached' | 'closed' | 'error';

function readActivePaletteTerminalTheme() {
  if (typeof window === 'undefined' || typeof document === 'undefined') {
    return {
      background: '#0d0b0a',
      foreground: '#ebe6da',
      cursor: '#d9b45a',
      selectionBackground: 'rgba(217, 180, 90, 0.28)',
    };
  }
  const cs = getComputedStyle(document.documentElement);
  const bg =
    cs.getPropertyValue('--surface').trim() ||
    cs.getPropertyValue('--ground').trim() ||
    '#0f0d0c';
  const fg = cs.getPropertyValue('--text').trim() || '#ebe6da';
  const accent =
    cs.getPropertyValue('--gold').trim() ||
    cs.getPropertyValue('--accent').trim() ||
    '#d9b45a';
  return {
    background: bg,
    foreground: fg,
    cursor: accent,
    selectionBackground: 'rgba(217, 180, 90, 0.28)',
  };
}

export function TerminalPane({
  targetId,
  title,
  authMode = false,
  observeOnly = false,
  embedded = false,
  agentId,
  csrfToken,
  onOpenSplit,
  onClose,
}: TerminalPaneProps) {
  const hostRef = useRef<HTMLDivElement>(null);
  const wsRef = useRef<WebSocket | null>(null);
  const termRef = useRef<Terminal | null>(null);
  const fitRef = useRef<FitAddon | null>(null);
  const observeRef = useRef<boolean>(true);

  const [connState, setConnState] = useState<ConnState>('connecting');
  const [observe, setObserve] = useState<boolean>(true);
  const [serverObserveOnly, setServerObserveOnly] = useState<boolean>(observeOnly);
  const [isAuthMode, setIsAuthMode] = useState<boolean>(authMode);
  const [statusNote, setStatusNote] = useState<string>(
    observeOnly ? 'Attaching in sandboxed observe-only mode…' : 'Attaching in read-only observe mode…',
  );
  const [authUrlInput, setAuthUrlInput] = useState<string>('');
  const [relayId, setRelayId] = useState<string>('');
  const [relayExpiresAt, setRelayExpiresAt] = useState<number | null>(null);
  const [redirectUrl, setRedirectUrl] = useState<string>('');
  const [relayNote, setRelayNote] = useState<string>('');
  const [relayBusy, setRelayBusy] = useState<boolean>(false);

  const lockedObserveOnly = observeOnly || serverObserveOnly;
  observeRef.current = lockedObserveOnly ? true : observe;

  // Reset UI & relay state cleanly whenever the inspected terminal/job target changes.
  useEffect(() => {
    setConnState('connecting');
    setObserve(true);
    setServerObserveOnly(observeOnly);
    setIsAuthMode(authMode);
    setStatusNote(
      observeOnly ? 'Attaching in sandboxed observe-only mode…' : 'Attaching in read-only observe mode…',
    );
    setAuthUrlInput('');
    setRelayId('');
    setRelayExpiresAt(null);
    setRedirectUrl('');
    setRelayNote('');
    setRelayBusy(false);
  }, [targetId, authMode, observeOnly]);

  useEffect(() => {
    const container = hostRef.current;
    if (!container) return;

    const term = new Terminal({
      cursorBlink: !observeOnly,
      disableStdin: observeOnly,
      fontFamily: '"IBM Plex Mono", ui-monospace, SFMono-Regular, Menlo, monospace',
      fontSize: embedded ? 11.5 : 12.5,
      lineHeight: 1.32,
      scrollback: authMode ? 0 : 1500,
      theme: readActivePaletteTerminalTheme(),
    });
    const fit = new FitAddon();
    term.loadAddon(fit);
    term.open(container);
    try {
      fit.fit();
    } catch {
      /* container may be animating */
    }
    termRef.current = term;
    fitRef.current = fit;

    const proto = window.location.protocol === 'https:' ? 'wss:' : 'ws:';
    const wsUrl = `${proto}//${window.location.host}/_alex/jobs/terminal/${encodeURIComponent(targetId)}`;
    const ws = new WebSocket(wsUrl);
    ws.binaryType = 'arraybuffer';
    wsRef.current = ws;

    const decoder = new TextDecoder();

    ws.onopen = () => {
      setStatusNote('Connected · awaiting terminal frame…');
    };

    ws.onmessage = (event) => {
      if (event.data instanceof ArrayBuffer) {
        const text = decoder.decode(new Uint8Array(event.data), { stream: true });
        if (text) term.write(text);
        return;
      }
      if (typeof event.data === 'string') {
        try {
          const msg = JSON.parse(event.data) as {
            type?: string;
            observe?: boolean;
            observe_only?: boolean;
            auth_mode?: boolean;
            message?: string;
            reason?: string;
          };
          if (msg.type === 'attached') {
            const enforced = observeOnly || msg.observe_only === true;
            const obs = enforced ? true : msg.observe !== false;
            observeRef.current = enforced ? true : obs;
            term.options.disableStdin = enforced;
            term.options.cursorBlink = !enforced;
            setServerObserveOnly(enforced);
            setObserve(obs);
            if (typeof msg.auth_mode === 'boolean') setIsAuthMode(msg.auth_mode);
            setConnState('attached');
            setStatusNote(
              enforced
                ? 'Observe-only sandbox (read-only)'
                : obs
                  ? 'Observing live (read-only)'
                  : 'Interactive control active',
            );
          } else if (msg.type === 'closed') {
            setConnState('closed');
            setStatusNote(`Stream closed (${msg.reason ?? 'ended'})`);
          } else if (msg.type === 'error') {
            setStatusNote(msg.message ?? 'Terminal runtime notice');
          }
        } catch {
          /* ignore non-JSON text */
        }
      }
    };

    ws.onerror = () => {
      setConnState('error');
      setStatusNote('Terminal stream disconnected');
    };

    ws.onclose = () => {
      setConnState((prev) => (prev === 'error' ? 'error' : 'closed'));
    };

    const dataSub = term.onData((data) => {
      if (observeRef.current) return;
      if (ws.readyState === WebSocket.OPEN) {
        ws.send(JSON.stringify({ type: 'input', data }));
      }
    });

    const onResize = () => {
      try {
        fit.fit();
      } catch {
        return;
      }
      if (!observeRef.current && ws.readyState === WebSocket.OPEN) {
        ws.send(JSON.stringify({ type: 'resize', cols: term.cols, rows: term.rows }));
      }
    };
    const ro = new ResizeObserver(onResize);
    ro.observe(container);

    const mo =
      typeof MutationObserver !== 'undefined' && typeof document !== 'undefined'
        ? new MutationObserver(() => {
            term.options.theme = readActivePaletteTerminalTheme();
          })
        : null;
    if (mo && document.documentElement) {
      mo.observe(document.documentElement, {
        attributes: true,
        attributeFilter: ['style', 'class', 'data-theme', 'data-palette'],
      });
    }

    return () => {
      mo?.disconnect();
      ro.disconnect();
      dataSub.dispose();
      if (ws.readyState === WebSocket.OPEN) {
        try {
          ws.send(JSON.stringify({ type: 'detach' }));
        } catch {
          /* closing */
        }
      }
      ws.close();
      wsRef.current = null;
      term.dispose();
      termRef.current = null;
      fitRef.current = null;
    };
  }, [targetId, authMode, observeOnly, embedded]);

  const toggleControl = useCallback(() => {
    if (lockedObserveOnly) return;
    const ws = wsRef.current;
    const term = termRef.current;
    if (!ws || ws.readyState !== WebSocket.OPEN) return;
    if (observe) {
      ws.send(
        JSON.stringify({
          type: 'take_over',
          cols: term?.cols ?? 120,
          rows: term?.rows ?? 36,
        }),
      );
      term?.focus();
    } else {
      ws.send(JSON.stringify({ type: 'release' }));
    }
  }, [observe, lockedObserveOnly]);

  const registerOAuthListener = async () => {
    if (!agentId || !authUrlInput.trim()) return;
    const parsed = parseLoopbackOAuthParams(authUrlInput);
    if (!parsed) {
      setRelayNote(
        'Paste the CLI OAuth URL containing a loopback http://127.0.0.1:<port>/... redirect_uri and state.',
      );
      return;
    }
    setRelayBusy(true);
    setRelayNote('');
    const res = await registerAgentOAuthRelay(
      agentId,
      {
        port: parsed.port,
        path: parsed.path,
        state: parsed.state,
        job_id: targetId,
      },
      csrfToken,
    );
    setRelayBusy(false);
    setAuthUrlInput('');
    if (res.ok && res.data?.relay_id) {
      setRelayId(res.data.relay_id);
      setRelayExpiresAt(res.data.expires_at_ms);
      setRelayNote(
        `Registered single-use loopback slot for 127.0.0.1:${parsed.port}${parsed.path}. Now paste the browser's final callback URL below.`,
      );
    } else {
      setRelayNote(res.error ?? 'Could not register loopback OAuth listener.');
    }
  };

  const submitOAuthRelay = async (e: FormEvent) => {
    e.preventDefault();
    if (!agentId || !relayId.trim() || !redirectUrl.trim()) return;
    setRelayBusy(true);
    setRelayNote('');
    const res = await completeAgentOAuthRelay(
      agentId,
      { relay_id: relayId.trim(), redirect_url: redirectUrl.trim() },
      csrfToken,
    );
    setRelayBusy(false);
    setRedirectUrl('');
    if (res.ok) {
      setRelayId('');
      setRelayExpiresAt(null);
      setRelayNote(`Callback relayed cleanly (HTTP ${res.data?.upstream_status ?? 200}). Single-use slot consumed.`);
    } else {
      setRelayNote(res.error ?? 'Relay rejected.');
    }
  };

  return (
    <section
      className={embedded ? 'rfc7-terminal-pane is-embedded' : 'rfc7-terminal-pane'}
      data-observe-only={lockedObserveOnly ? 'true' : 'false'}
      aria-label={`Live terminal ${title}`}
    >
      <header className="rfc7-terminal-head">
        <div className="rfc7-terminal-title">
          <span className="rfc7-dot" data-state={connState} aria-hidden="true" />
          <strong>{title}</strong>
          <span className="rfc7-badge" data-mode={lockedObserveOnly || observe ? 'observe' : 'control'}>
            {lockedObserveOnly
              ? 'Observe-Only · Sandboxed'
              : observe
                ? 'Observe · Read-Only'
                : 'Interactive Control'}
          </span>
        </div>
        <div className="rfc7-terminal-actions">
          {!lockedObserveOnly && (
            <button
              type="button"
              className="rfc7-btn-ghost"
              disabled={connState !== 'attached'}
              onClick={toggleControl}
            >
              {observe ? 'Take over' : 'Release to observe'}
            </button>
          )}
          {onOpenSplit && (
            <button
              type="button"
              className="rfc7-btn-ghost"
              onClick={onOpenSplit}
            >
              Open Split Terminal
            </button>
          )}
          {onClose && (
            <button
              type="button"
              className="rfc7-icon-btn"
              aria-label="Detach terminal inspector (keeps task running)"
              title="Detach (task keeps running)"
              onClick={onClose}
            >
              <CloseIcon size={15} />
            </button>
          )}
        </div>
      </header>

      <div className="rfc7-terminal-meta">
        <span>{statusNote}</span>
        <span>Closing detaches cleanly · background task keeps running</span>
      </div>

      <div ref={hostRef} className="rfc7-xterm-host" />

      {isAuthMode && agentId && (
        <form className="rfc7-oauth-relay" onSubmit={submitOAuthRelay}>
          <div className="rfc7-oauth-label">
            Loopback OAuth callback relay (2-step single-use · never logged or persisted)
          </div>
          {!relayId ? (
            <div className="rfc7-oauth-row">
              <input
                type="password"
                value={authUrlInput}
                onChange={(e) => setAuthUrlInput(e.target.value)}
                placeholder="1. Paste CLI OAuth URL (with loopback redirect_uri & state)"
                autoComplete="off"
                spellCheck={false}
                style={{ gridColumn: '1 / 3' }}
              />
              <button
                type="button"
                className="rfc7-btn-gold"
                disabled={relayBusy || !authUrlInput.trim()}
                onClick={() => void registerOAuthListener()}
              >
                {relayBusy ? 'Registering…' : 'Register listener'}
              </button>
            </div>
          ) : (
            <div className="rfc7-oauth-row">
              <input
                type="password"
                value={redirectUrl}
                onChange={(e) => setRedirectUrl(e.target.value)}
                placeholder="2. Paste final http://127.0.0.1:.../callback?code=...&state=... URL"
                autoComplete="off"
                spellCheck={false}
                style={{ gridColumn: '1 / 3' }}
              />
              <button
                type="submit"
                className="rfc7-btn-gold"
                disabled={relayBusy || !redirectUrl.trim()}
              >
                {relayBusy ? 'Relaying…' : 'Relay once'}
              </button>
            </div>
          )}
          {relayId && relayExpiresAt && (
            <p className="rfc7-oauth-note">
              Slot active (bound to this sign-in session · expires in{' '}
              {Math.max(1, Math.round((relayExpiresAt - Date.now()) / 1000))}s).{' '}
              <button
                type="button"
                className="rfc7-btn-ghost"
                onClick={() => {
                  setRelayId('');
                  setRelayExpiresAt(null);
                }}
              >
                Reset
              </button>
            </p>
          )}
          {relayNote && <p className="rfc7-oauth-note">{relayNote}</p>}
        </form>
      )}
    </section>
  );
}
