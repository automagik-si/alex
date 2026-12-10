import { useState } from 'react';
import { SOURCES, type SourceId } from '../data/sources';
import { useConnectDesk } from '../flow/useConnect';
import type { SshSealReceipt } from '../lib/connect';
import { ArrowIcon, LockIcon, TickIcon } from './icons';
import { Mark } from './Mark';

export interface VaultSealCardProps {
  turn: string;
  hostname: string;
  services: SourceId[];
  status: 'ready' | 'sealing' | 'done' | 'error';
  sealed: SshSealReceipt[];
  needsManual: SourceId[];
  error: string | null;
  folded: boolean;
  onSeal: () => void;
  onManual: (services: SourceId[]) => void;
}

export function VaultSealCardView({
  hostname,
  services,
  status,
  sealed,
  needsManual,
  error,
  folded,
  onSeal,
  onManual,
}: VaultSealCardProps) {
  const c = useConnectDesk();
  const report = c.state?.host.lastExplore ?? null;
  const [showRefs, setShowRefs] = useState(false);

  const sealing = status === 'sealing' || c.sealing;
  const done = status === 'done';
  const totalSealedRefs = sealed.reduce((acc, s) => acc + s.refCount, 0);

  return (
    <div className={folded ? 'fold is-closed' : 'fold'} inert={folded}>
      <div className="fold-in">
        <div className="fold-pad">
          <section className="wz vs" data-status={status} aria-label="Cofre pós-quântico Alex Vault">
            <header className="vs-head">
              <span className="vs-mark" aria-hidden="true">
                {done ? <TickIcon /> : <LockIcon />}
              </span>
              <div className="vs-titles">
                <h3 className="vs-name">Alex Vault</h3>
                <span className="vs-suite">proteção pós-quântica · travado neste dispositivo</span>
              </div>
              {done && (
                <span className="tc-badge vs-badge" role="status">
                  {totalSealedRefs} selada{totalSealedRefs === 1 ? '' : 's'}
                </span>
              )}
            </header>

            {!done ? (
              <>
                <p className="vs-copy">
                  Antes de salvar qualquer chave, destranquei nosso cofre pós-quântico neste dispositivo. As credenciais escolhidas vão direto de <b>{hostname}</b> para o cofre — elas nunca passam por este chat, pelo navegador ou por qualquer modelo.
                </p>

                <ul className="vs-plan" aria-label="Serviços prontos para selar">
                  {services.map((sid) => {
                    const source = SOURCES[sid];
                    const found = report?.services.find((s) => s.id === sid);
                    const keys = found ? [...new Set(found.credentialSources.flatMap((cs) => cs.keys))] : [];
                    const hasEnv = Boolean(found?.credentialSources.some((cs) => cs.kind === 'env_file' || cs.kind === 'docker_env'));
                    const note = hasEnv
                      ? `${keys.length} chave${keys.length === 1 ? '' : 's'} · ${keys.slice(0, 2).join(', ')}${keys.length > 2 ? ` +${keys.length - 2}` : ''}`
                      : found?.localEndpoint
                        ? `endereço local · ${found.localEndpoint}`
                        : 'informar manualmente';

                    return (
                      <li key={sid} className="vs-row">
                        <Mark id={source.mark} />
                        <span className="vs-row-name">{source.name}</span>
                        <span className="vs-row-meta">{note}</span>
                      </li>
                    );
                  })}
                </ul>

                {error && <p className="desk-note is-bad" role="alert">{error}</p>}

                <footer className="wz-foot">
                  <button type="button" className="link" disabled={sealing || folded} onClick={() => onManual(services)}>
                    Informar manualmente
                  </button>
                  <div className="wz-acts">
                    <button type="button" className="wz-go" disabled={sealing || folded || services.length === 0} onClick={onSeal}>
                      {sealing ? <i className="spin" aria-hidden="true" /> : <LockIcon />}
                      <span>{sealing ? 'Selando no cofre…' : `Selar ${services.length} no Alex Vault`}</span>
                      {!sealing && <ArrowIcon />}
                    </button>
                  </div>
                </footer>
              </>
            ) : (
              <>
                <ul className="vs-sealed" aria-label="Recibos selados no cofre">
                  {sealed.map((item) => {
                    const source = SOURCES[item.id as SourceId];
                    return (
                      <li key={item.id} className="vs-row is-done">
                        <TickIcon />
                        {source && <Mark id={source.mark} />}
                        <span className="vs-row-name">{item.label}</span>
                        <span className="vs-row-meta">
                          {item.refCount} selada{item.refCount === 1 ? '' : 's'}{item.host ? ` · ${item.host}` : ''}
                        </span>
                      </li>
                    );
                  })}
                </ul>

                {showRefs && sealed.length > 0 && (
                  <div className="vs-refs">
                    {sealed.flatMap((s) =>
                      s.refs.map((ref) => {
                        const key = ref.split('/').pop() ?? '';
                        const preview = s.maskedPreviews[key] ?? '•••';
                        return (
                          <div key={ref} className="vs-ref-line">
                            <code>{ref}</code>
                            <span>{preview}</span>
                          </div>
                        );
                      }),
                    )}
                  </div>
                )}

                <footer className="vs-foot">
                  <button type="button" className="link" aria-expanded={showRefs} onClick={() => setShowRefs((v) => !v)}>
                    {showRefs ? 'Ocultar referências' : 'Ver referências mascaradas'}
                  </button>
                  {needsManual.length > 0 && (
                    <button type="button" className="link" onClick={() => onManual(needsManual)}>
                      Concluir {needsManual.length} manualmente →
                    </button>
                  )}
                </footer>
              </>
            )}
          </section>
        </div>
      </div>
    </div>
  );
}
