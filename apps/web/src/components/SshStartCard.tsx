import { useEffect, useId, useRef, useState, type FormEvent } from 'react';
import { useConnectDesk } from '../flow/useConnect';
import { RE_SSH_TARGET } from '../lib/connect';
import { ArrowIcon } from './icons';
import { Mark } from './Mark';

export interface SshStartCardProps {
  turn: string;
  origin: string;
  folded: boolean;
  onExplore: (target: string) => void;
  onManual: () => void;
  onSkip: () => void;
}

async function copyText(text: string): Promise<boolean> {
  try {
    if (window.isSecureContext && navigator.clipboard) {
      await navigator.clipboard.writeText(text);
      return true;
    }
  } catch {
    // Fallback abaixo
  }
  const area = document.createElement('textarea');
  area.value = text;
  area.setAttribute('readonly', '');
  area.style.cssText = 'position:fixed;top:0;left:0;opacity:0;pointer-events:none';
  document.body.append(area);
  area.select();
  let ok = false;
  try { ok = document.execCommand('copy'); } catch { ok = false; }
  area.remove();
  return ok;
}

export function SshStartCardView({ folded, onExplore, onManual, onSkip }: SshStartCardProps) {
  const c = useConnectDesk();
  const targetId = useId();
  const errorId = useId();
  const strip = useRef<HTMLElement>(null);
  const input = useRef<HTMLInputElement>(null);
  const asked = useRef(false);

  const grant = c.state?.host.ssh ?? null;
  const savedTarget = c.state?.host.sshTarget ?? '';
  const [valid, setValid] = useState(Boolean(savedTarget && RE_SSH_TARGET.test(savedTarget)));
  const [copied, setCopied] = useState<'install' | 'revoke' | 'blocked' | null>(null);

  useEffect(() => {
    if (!c.state || grant || asked.current) return;
    asked.current = true;
    void c.loadSshKey();
  }, [c, grant]);

  useEffect(() => {
    if (savedTarget && input.current && !input.current.value) {
      input.current.value = savedTarget;
      setValid(RE_SSH_TARGET.test(savedTarget));
    }
  }, [savedTarget]);

  useEffect(() => {
    if (!copied) return;
    const t = window.setTimeout(() => setCopied(null), 1800);
    return () => window.clearTimeout(t);
  }, [copied]);

  const copy = async (which: 'install' | 'revoke') => {
    if (!grant) return;
    const ok = await copyText(which === 'install' ? grant.installCommand : grant.revokeCommand);
    if (!ok && strip.current) {
      const range = document.createRange();
      range.selectNodeContents(strip.current);
      window.getSelection()?.removeAllRanges();
      window.getSelection()?.addRange(range);
    }
    setCopied(ok ? which : 'blocked');
  };

  const submit = (e?: FormEvent) => {
    e?.preventDefault();
    if (folded || c.probing) return;
    const raw = (input.current?.value ?? '').trim().replace(/^ssh\s+/i, '');
    if (!RE_SSH_TARGET.test(raw)) return;
    onExplore(raw);
  };

  return (
    <div className={folded ? 'fold is-closed' : 'fold'} inert={folded}>
      <div className="fold-in">
        <div className="fold-pad">
          <form className="wz ssh-start" onSubmit={submit} autoComplete="off" aria-label="Conectar SSH somente leitura">
            <header className="slide-head">
              <span className="slide-mark"><Mark id="ssh" /></span>
              <h3 className="slide-name">Começar com SSH somente leitura</h3>
              <p className="slide-hint">Um comando autoriza minha chave; depois mapeio o que roda lá sem ler nenhum segredo.</p>
            </header>

            <div className="slide-fields">
              <div className="fld">
                <div className="ssh-row">
                  <span className="fld-l">1 · Autorize no seu servidor</span>
                  <button type="button" className="link" disabled={!grant || folded} onClick={() => void copy('revoke')}>
                    {copied === 'revoke' ? 'Comando de revogação copiado ✓' : 'Revogar'}
                  </button>
                  <button type="button" className="ssh-copy" data-done={copied === 'install' ? '' : undefined} disabled={!grant || folded} onClick={() => void copy('install')}>
                    {copied === 'install' ? 'Copiado ✓' : copied === 'blocked' ? 'Selecionado · copie' : 'Copiar'}
                  </button>
                </div>
                {grant ? (
                  <code
                    ref={strip}
                    className="ssh-cmd"
                    tabIndex={folded ? -1 : 0}
                    title="Clique para copiar"
                    onClick={() => void copy('install')}
                    onKeyDown={(e) => { if (e.key === 'Enter') { e.preventDefault(); void copy('install'); } }}
                  >
                    {grant.installCommand}
                  </code>
                ) : (
                  <p className="desk-wait" role="status"><span className="bt-shimmer">Preparando minha chave de sandbox…</span></p>
                )}
              </div>

              <div className="fld">
                <label className="fld-l" htmlFor={targetId}>2 · Servidor</label>
                <input
                  ref={input}
                  id={targetId}
                  className="fld-in"
                  type="text"
                  inputMode="url"
                  enterKeyHint="go"
                  name="alex-ssh-start-target"
                  placeholder="usuario@servidor"
                  defaultValue={savedTarget}
                  aria-describedby={c.sshError ? errorId : undefined}
                  aria-invalid={c.sshError && !c.probing ? true : undefined}
                  onInput={(e) => setValid(RE_SSH_TARGET.test(e.currentTarget.value.trim().replace(/^ssh\s+/i, '')))}
                  spellCheck={false}
                  autoCorrect="off"
                  autoCapitalize="off"
                  autoComplete="off"
                />
                {c.sshError && !c.probing && (
                  <p id={errorId} className="desk-note is-bad" role="alert">{c.sshError}</p>
                )}
              </div>
            </div>

            <footer className="wz-foot">
              <div className="ssh-start-alt">
                <button type="button" className="link" disabled={folded || c.probing} onClick={onManual}>Ou escolher serviços manualmente</button>
                <span className="ssh-start-sep" aria-hidden="true">·</span>
                <button type="button" className="link" disabled={folded || c.probing} onClick={onSkip}>Pular por enquanto</button>
              </div>
              <div className="wz-acts">
                <button type="submit" className="wz-go" disabled={folded || !valid || c.probing}>
                  {c.probing ? <i className="spin" aria-hidden="true" /> : null}
                  <span>{c.probing ? 'Explorando…' : 'Conectar e explorar'}</span>
                  {!c.probing && <ArrowIcon />}
                </button>
              </div>
            </footer>
          </form>
        </div>
      </div>
    </div>
  );
}
