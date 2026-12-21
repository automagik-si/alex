import { useEffect, useRef, useState, type FormEvent } from 'react';
import { createPortal } from 'react-dom';
import {
  fetchAuthMethods,
  loginOwnerToken,
  startAutomagikIdLogin,
  type AuthMethodsResponse,
} from '../lib/identityApi';

interface OwnerAuthGateProps {
  onAuthenticated: (csrfToken?: string) => void;
}

const FALLBACK_AUTH_METHODS: AuthMethodsResponse = {
  automagik_id: { enabled: false, issuer: '', client_id: '', claim_pending: false },
  owner_token: { enabled: true },
};

const AUTH_ERROR_MESSAGES: Record<string, string> = {
  invalid_state: 'Your sign-in session expired or was already used. Please try again.',
  provider_error: 'Sign-in was cancelled or declined by Automagik ID.',
  missing_code: 'Sign-in did not return an authorization code. Please try again.',
  token_exchange_failed: 'Could not verify your Automagik ID sign-in. Please try again.',
  invalid_token: 'Could not verify your Automagik ID sign-in. Please try again.',
  unauthorized_owner: 'This Automagik ID account is not authorized for this Alex instance.',
  oidc_disabled: 'Automagik ID sign-in is not enabled on this instance.',
  invalid_origin:
    'Sign-in could not be completed from this address. Open Alex from its configured URL and try again.',
  oidc_error: 'Sign-in failed. Please try again.',
};

const DEFAULT_AUTH_ERROR = 'Sign-in failed. Please try again.';

function mapAuthError(code: string): string {
  return Object.prototype.hasOwnProperty.call(AUTH_ERROR_MESSAGES, code)
    ? AUTH_ERROR_MESSAGES[code]
    : DEFAULT_AUTH_ERROR;
}

function isValidAuthMethods(data: unknown): data is AuthMethodsResponse {
  if (!data || typeof data !== 'object') return false;
  const candidate = data as Partial<AuthMethodsResponse>;
  if (
    typeof candidate.automagik_id?.enabled !== 'boolean' ||
    typeof candidate.owner_token?.enabled !== 'boolean'
  ) {
    return false;
  }
  if (
    candidate.automagik_id.claim_pending !== undefined &&
    typeof candidate.automagik_id.claim_pending !== 'boolean'
  ) {
    return false;
  }
  if (candidate.automagik_id.enabled) {
    if (
      typeof candidate.automagik_id.issuer !== 'string' ||
      candidate.automagik_id.issuer.trim().length === 0
    ) {
      return false;
    }
  }
  return true;
}

function isAllowedAuthOrigin(url: URL): boolean {
  const host = url.hostname.toLowerCase();
  const isLoopback = host === '127.0.0.1' || host === 'localhost' || host === '[::1]';
  return url.protocol === 'https:' || (url.protocol === 'http:' && isLoopback);
}

function isValidAuthorizeUrl(rawUrl: string, issuer: string): boolean {
  const trimmedIssuer = issuer.trim();
  if (!trimmedIssuer) return false;
  let parsed: URL;
  let issuerUrl: URL;
  try {
    parsed = new URL(rawUrl);
    issuerUrl = new URL(trimmedIssuer);
  } catch {
    return false;
  }
  if (!isAllowedAuthOrigin(issuerUrl)) return false;
  if (parsed.protocol !== issuerUrl.protocol || parsed.origin !== issuerUrl.origin) {
    return false;
  }
  if (parsed.username || parsed.password) return false;
  const expectedPath = `${issuerUrl.pathname.replace(/\/+$/, '')}/oauth2/authorize`;
  return parsed.pathname === expectedPath;
}

export function OwnerAuthGate({ onAuthenticated }: OwnerAuthGateProps) {
  const [methods, setMethods] = useState<AuthMethodsResponse | null>(null);
  const [token, setToken] = useState('');
  const [busy, setBusy] = useState(false);
  const [oidcBusy, setOidcBusy] = useState(false);
  const [error, setError] = useState('');
  const mountedRef = useRef(true);

  useEffect(() => {
    mountedRef.current = true;
    const params = new URLSearchParams(window.location.search);
    const code = params.get('auth_error');
    if (code !== null) {
      setError(mapAuthError(code));
      params.delete('auth_error');
      const nextSearch = params.toString();
      const nextUrl = `${window.location.pathname}${nextSearch ? `?${nextSearch}` : ''}${window.location.hash}`;
      window.history.replaceState(window.history.state, '', nextUrl);
    }

    let cancelled = false;
    void fetchAuthMethods().then((res) => {
      if (cancelled) return;
      if (res.ok && isValidAuthMethods(res.data)) {
        setMethods(res.data);
      } else {
        setMethods(FALLBACK_AUTH_METHODS);
      }
    });

    return () => {
      cancelled = true;
      mountedRef.current = false;
    };
  }, []);

  const startOidc = async () => {
    if (!methods || oidcBusy || busy) return;
    setOidcBusy(true);
    setError('');
    const res = await startAutomagikIdLogin(methods.automagik_id.start_path);
    if (!mountedRef.current) return;
    const authorizeUrl = typeof res.data?.authorize_url === 'string' ? res.data.authorize_url : '';
    if (!res.ok || !authorizeUrl) {
      setOidcBusy(false);
      setError(res.error ?? 'Could not start Automagik ID sign-in.');
      return;
    }
    if (!isValidAuthorizeUrl(authorizeUrl, methods.automagik_id.issuer ?? '')) {
      setOidcBusy(false);
      setError('Received an invalid Automagik ID authorization URL.');
      return;
    }
    window.location.assign(authorizeUrl);
  };

  const submit = async (e: FormEvent) => {
    e.preventDefault();
    if (!token.trim() || busy || oidcBusy) return;
    setBusy(true);
    setError('');
    const res = await loginOwnerToken(token.trim());
    if (!mountedRef.current) return;
    setBusy(false);
    setToken('');
    if (res.ok && res.data?.authenticated) {
      onAuthenticated(res.data.csrf_token);
    } else {
      setError(res.error ?? 'Invalid owner token');
    }
  };

  const renderBody = () => {
    if (methods === null) {
      return (
        <>
          <p className="rfc7-eyebrow">Personal Arca</p>
          <h2>Sign in to Alex</h2>
          <p className="rfc7-muted-note" role="status">
            Checking sign-in methods…
          </p>
        </>
      );
    }

    if (methods.automagik_id.enabled) {
      const claimPending = methods.automagik_id.claim_pending === true;
      return (
        <>
          <p className="rfc7-eyebrow">Personal Arca · Automagik ID</p>
          <h2>{claimPending ? 'Claim this Alex' : 'Sign in to Alex'}</h2>
          <p className="rfc7-muted-note">
            {claimPending ? (
              'First sign-in binds this Alex to your Automagik ID.'
            ) : (
              <>
                Continue with Automagik ID to mint a secure <code>HttpOnly</code> session cookie.
                Zero tokens are stored in <code>localStorage</code> or URL parameters.
              </>
            )}
          </p>
          {error && (
            <p className="rfc7-error" role="alert">
              {error}
            </p>
          )}
          <button
            type="button"
            className="rfc7-btn-gold rfc7-auth-primary-btn"
            disabled={oidcBusy || busy}
            onClick={() => void startOidc()}
          >
            {oidcBusy
              ? 'Redirecting…'
              : claimPending
                ? 'Claim this Alex with Automagik ID'
                : 'Sign in with Automagik ID'}
          </button>
          {methods.owner_token.enabled && (
            <details className="rfc7-auth-breakglass">
              <summary>Break-glass owner token</summary>
              <form onSubmit={submit}>
                <input
                  type="password"
                  value={token}
                  onChange={(e) => setToken(e.target.value)}
                  placeholder="Owner daemon token"
                  autoComplete="current-password"
                  disabled={busy || oidcBusy}
                />
                <button
                  type="submit"
                  className="rfc7-btn-secondary"
                  disabled={busy || oidcBusy || !token.trim()}
                >
                  {busy ? 'Unlocking…' : 'Sign in with token'}
                </button>
              </form>
            </details>
          )}
        </>
      );
    }

    if (methods.owner_token.enabled) {
      return (
        <>
          <p className="rfc7-eyebrow">Personal Arca · Single-Origin Session</p>
          <h2>Unlock your Alex</h2>
          <p className="rfc7-muted-note">
            Enter your Arca owner token once to mint a secure <code>HttpOnly</code> session cookie.
            Zero tokens are stored in <code>localStorage</code> or URL parameters.
          </p>
          <form onSubmit={submit}>
            <input
              type="password"
              value={token}
              onChange={(e) => setToken(e.target.value)}
              placeholder="Owner daemon token"
              autoComplete="current-password"
              autoFocus
              disabled={busy}
            />
            {error && (
              <p className="rfc7-error" role="alert">
                {error}
              </p>
            )}
            <button type="submit" className="rfc7-btn-gold" disabled={busy || !token.trim()}>
              {busy ? 'Unlocking…' : 'Sign in'}
            </button>
          </form>
        </>
      );
    }

    return (
      <>
        <p className="rfc7-eyebrow">Personal Arca</p>
        <h2>Sign-in unavailable</h2>
        <p className="rfc7-muted-note">
          No browser sign-in methods are enabled for this Alex instance. Enable Automagik ID or
          owner-token sign-in in your server configuration.
        </p>
        {error && (
          <p className="rfc7-error" role="alert">
            {error}
          </p>
        )}
      </>
    );
  };

  return createPortal(
    <div className="rfc7-auth-backdrop" role="dialog" aria-modal="true" aria-label="Owner sign in">
      <div className="rfc7-auth-card">{renderBody()}</div>
    </div>,
    document.body,
  );
}
