import { useMemo, useState } from 'react';
import { asSourceId, SOURCES, type SourceId } from '../data/sources';
import { useConnectDesk } from '../flow/useConnect';
import { isConnected } from './ConnectWizard';
import { ArrowIcon, TickIcon } from './icons';
import { Mark } from './Mark';

export interface DiscoveredSelectCardProps {
  turn: string;
  hostname: string;
  preselected: SourceId[];
  folded: boolean;
  settled: 'open' | 'done' | 'skipped';
  onContinue: (selected: SourceId[]) => void;
  onReExplore: () => void;
  onAddManual: () => void;
  onSkip: () => void;
}

export function DiscoveredSelectCardView({
  hostname,
  preselected,
  folded,
  settled,
  onContinue,
  onReExplore,
  onAddManual,
  onSkip,
}: DiscoveredSelectCardProps) {
  const c = useConnectDesk();
  const report = c.state?.host.lastExplore ?? null;

  const discovered = useMemo(() => {
    if (!report) return [];
    return report.services
      .map((svc) => {
        const sid = asSourceId(svc.id);
        return sid && sid !== 'ssh' ? { sid, svc } : null;
      })
      .filter((x): x is NonNullable<typeof x> => x !== null);
  }, [report]);

  const initialPick = useMemo<SourceId[]>(() => {
    const avail: SourceId[] = discovered.map((d) => d.sid);
    const wanted = preselected.filter((id) => avail.includes(id));
    if (wanted.length) return wanted;
    const unconnected = avail.filter((id) => !isConnected(c.state, id));
    return unconnected.length ? unconnected : avail;
  }, [discovered, preselected, c.state]);

  const [picked, setPicked] = useState<SourceId[]>(initialPick);
  const open = settled === 'open' && !folded;
  const busy = c.probing || c.sealing;
  const locked = !open || busy;
  const allIds = discovered.map((d) => d.sid);
  const allPicked = allIds.length > 0 && allIds.every((id) => picked.includes(id));

  const toggle = (id: SourceId) => {
    if (locked) return;
    setPicked((prev) => (prev.includes(id) ? prev.filter((x) => x !== id) : [...prev, id]));
  };

  return (
    <div className={folded ? 'fold is-closed' : 'fold'} inert={folded}>
      <div className="fold-in">
        <div className="fold-pad">
          <section className="wz ds" aria-label={`Selecionar serviços encontrados em ${hostname}`}>
            <header className="wz-head">
              <span className="wz-cap">Descobertos em {report?.hostname || hostname}</span>
              <i className="wz-rule" aria-hidden="true" />
              {allIds.length > 1 && !allPicked && (
                <button type="button" className="link" disabled={locked} onClick={() => setPicked(allIds)}>
                  Selecionar tudo
                </button>
              )}
              {picked.length > 0 && (
                <button type="button" className="link" disabled={locked} onClick={() => setPicked([])}>
                  Limpar
                </button>
              )}
            </header>

            {discovered.length > 0 ? (
              <div className="src-grid" role="group" aria-label="Serviços descobertos para conectar">
                {discovered.map(({ sid, svc }) => {
                  const source = SOURCES[sid];
                  const on = picked.includes(sid);
                  const connected = isConnected(c.state, sid);
                  const keyCount = new Set(svc.credentialSources.flatMap((cs) => cs.keys)).size;
                  const ports = svc.ports.slice(0, 2).map((p) => `:${p}`).join(', ');
                  const detail = [
                    ports || svc.runtimes.join(', '),
                    svc.credentialSources.some((cs) => cs.kind === 'env_file' || cs.kind === 'docker_env')
                      ? `${keyCount} chave${keyCount === 1 ? '' : 's'} identificada${keyCount === 1 ? '' : 's'}`
                      : svc.localEndpoint
                        ? 'rodando localmente'
                        : 'informar manualmente',
                  ].filter(Boolean).join(' · ');

                  return (
                    <button
                      key={sid}
                      type="button"
                      className={on ? 'src jr-in is-on' : 'src jr-in'}
                      aria-pressed={on}
                      disabled={locked}
                      onClick={() => toggle(sid)}
                    >
                      <Mark id={source.mark} />
                      <span className="src-text">
                        <span className="src-name">
                          <span className="src-title">{source.name}</span>
                          {connected && <span className="src-badge">Conectado</span>}
                          {!connected && svc.hasCredentials && <span className="src-badge is-creds">Chaves encontradas</span>}
                        </span>
                        <span className="src-blurb">{detail}</span>
                      </span>
                      <i className="src-dot" aria-hidden="true"><TickIcon /></i>
                    </button>
                  );
                })}
              </div>
            ) : (
              <p className="desk-quiet">Nada foi detectado automaticamente nesta máquina ainda — você ainda pode adicionar serviços abaixo.</p>
            )}

            <footer className="wz-foot">
              <div className="ssh-start-alt">
                <button type="button" className="link" disabled={locked} onClick={onReExplore}>Reexplorar</button>
                <span className="ssh-start-sep" aria-hidden="true">·</span>
                <button type="button" className="link" disabled={locked} onClick={onAddManual}>+ Adicionar manualmente</button>
                <span className="ssh-start-sep" aria-hidden="true">·</span>
                <button type="button" className="link" disabled={locked} onClick={onSkip}>Pular</button>
              </div>
              <div className="wz-acts">
                <button
                  type="button"
                  className="wz-go"
                  disabled={locked || picked.length === 0}
                  onClick={() => onContinue(allIds.filter((id) => picked.includes(id)))}
                >
                  <span>{picked.length ? `Continuar com ${picked.length}` : 'Selecionar serviços'}</span>
                  {picked.length > 0 && <ArrowIcon />}
                </button>
              </div>
            </footer>
          </section>
        </div>
      </div>
    </div>
  );
}
