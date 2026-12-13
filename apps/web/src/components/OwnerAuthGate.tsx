import { useState, type FormEvent } from 'react';
import { createPortal } from 'react-dom';
import { loginOwnerToken } from '../lib/identityApi';

interface OwnerAuthGateProps {
  onAuthenticated: (csrfToken?: string) => void;
}

export function OwnerAuthGate({ onAuthenticated }: OwnerAuthGateProps) {
  const [token, setToken] = useState('');
  const [busy, setBusy] = useState(false);
  const [error, setError] = useState('');

  const submit = async (e: FormEvent) => {
    e.preventDefault();
    if (!token.trim()) return;
    setBusy(true);
    setError('');
    const res = await loginOwnerToken(token.trim());
    setBusy(false);
    setToken('');
    if (res.ok && res.data?.authenticated) {
      onAuthenticated(res.data.csrf_token);
    } else {
      setError(res.error ?? 'Invalid owner token');
    }
  };

  return createPortal(
    <div className="rfc7-auth-backdrop" role="dialog" aria-modal="true" aria-label="Owner sign in">
      <form className="rfc7-auth-card" onSubmit={submit}>
        <p className="rfc7-eyebrow">Personal Arca · Single-Origin Session</p>
        <h2>Unlock your Alex</h2>
        <p className="rfc7-muted-note">
          Enter your Arca owner token once to mint a secure <code>HttpOnly</code> session cookie.
          Zero tokens are stored in <code>localStorage</code> or URL parameters.
        </p>
        <input
          type="password"
          value={token}
          onChange={(e) => setToken(e.target.value)}
          placeholder="Owner daemon token"
          autoComplete="current-password"
          autoFocus
        />
        {error && <p className="rfc7-error">{error}</p>}
        <button type="submit" className="rfc7-btn-gold" disabled={busy || !token.trim()}>
          {busy ? 'Unlocking…' : 'Sign in'}
        </button>
      </form>
    </div>,
    document.body,
  );
}
