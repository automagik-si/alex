import { useEffect, useId, useState } from 'react';
import { asSourceId, SOURCES } from '../data/sources';
import { useConnectDesk } from '../flow/useConnect';
import type { ExploreStep } from '../lib/connect';
import { TickIcon } from './icons';
import { Mark } from './Mark';

export interface ExploreTaskCardProps {
  turn: string;
  target: string;
  hostname: string | null;
  status: 'running' | 'done' | 'error';
  depth: 'standard' | 'deep';
  steps: ExploreStep[];
  elapsedMs: number | null;
  error: string | null;
  collapsed: boolean;
  onDigDeeper?: () => void;
}

const fmtDuration = (ms: number | null): string => {
  if (ms === null) return '';
  return ms >= 1000 ? `${(ms / 1000).toFixed(1)} s` : `${Math.max(1, Math.round(ms))} ms`;
};

export function ExploreTaskCardView(props: ExploreTaskCardProps) {
  const { target, hostname, status, depth, steps, elapsedMs, error, collapsed, onDigDeeper } = props;
  const c = useConnectDesk();
  const bodyId = useId();
  const [open, setOpen] = useState(!collapsed);
  const [showOther, setShowOther] = useState(false);

  useEffect(() => {
    setOpen(!collapsed);
  }, [collapsed]);

  const running = status === 'running';
  const failed = status === 'error';
  const report = c.state?.host.lastExplore ?? null;
  const displayHost = hostname || report?.hostname || target || 'servidor';
  const expanded = running || open;

  const svcCount = report?.services.length ?? 0;
  const badge = running
    ? depth === 'deep' ? 'Investigando mais fundo' : 'Explorando'
    : failed
      ? 'Não foi possível alcançar'
      : `${svcCount} serviço${svcCount === 1 ? '' : 's'} · ${fmtDuration(elapsedMs)}`;

  return (
    <section
      className="tc ex"
      data-status={status}
      data-open={expanded ? '' : undefined}
      aria-label={`Tarefa delegada · Explorar ${displayHost}`}
      aria-busy={running || undefined}
    >
      <header className="tc-head">
        <span className="tc-icon" aria-hidden="true">
          {running ? <i className="tc-orb" /> : <TickIcon />}
        </span>
        <code className="tc-tool">task.explore</code>
        <span className="ex-host">{displayHost}</span>
        <span className="ex-ro">somente leitura</span>
        <span className="tc-badge" role="status">{badge}</span>
        {!running && (
          <button
            type="button"
            className="link tc-toggle"
            aria-expanded={expanded}
            aria-controls={bodyId}
            onClick={() => setOpen((v) => !v)}
          >
            {expanded ? 'Recolher' : 'Expandir'}
          </button>
        )}
      </header>

      <div className={expanded ? 'fold' : 'fold is-closed'} id={bodyId} inert={!expanded}>
        <div className="fold-in">
          <div className="ex-body">
            {steps.length > 0 && (
              <ol className="ex-steps" aria-label="Etapas da exploração">
                {steps.map((s) => (
                  <li key={s.id} className="ex-step" data-status={s.status}>
                    <span className="ex-step-dot" aria-hidden="true">
                      {s.status === 'running' ? <i className="spin" /> : s.status === 'done' ? <TickIcon /> : '!'}
                    </span>
                    <span className="ex-step-main">
                      <b className="ex-step-label">{s.label}</b>
                      <span className={s.status === 'running' ? 'ex-step-detail bt-shimmer' : 'ex-step-detail'}>
                        {s.detail}
                      </span>
                    </span>
                    {s.elapsedMs !== undefined && (
                      <span className="ex-step-ms">{fmtDuration(s.elapsedMs)}</span>
                    )}
                  </li>
                ))}
              </ol>
            )}

            {failed && (
              <p className="desk-note is-bad" role="alert">
                {error || 'Não foi possível inspecionar este servidor SSH.'}
              </p>
            )}

            {status === 'done' && report && report.services.length > 0 && (
              <div className="ex-mapped">
                <div className="ex-pills" role="list" aria-label="Serviços descobertos">
                  {report.services.map((svc) => {
                    const sid = asSourceId(svc.id);
                    const portTag = svc.ports.slice(0, 2).map((p) => `:${p}`).join(' ');
                    return (
                      <span key={svc.id} role="listitem" className="ex-pill" title={svc.instances.join(' · ')}>
                        {sid && <Mark id={SOURCES[sid].mark} />}
                        <span className="ex-pill-name">{svc.label}</span>
                        {portTag && <code className="ex-pill-port">{portTag}</code>}
                        {svc.hasCredentials && <i className="ex-cred-dot" title="Fonte de credencial identificada (apenas metadados)" aria-hidden="true" />}
                      </span>
                    );
                  })}
                </div>

                {report.deepExtras && (report.deepExtras.composeFiles.length > 0 || report.deepExtras.proxyHosts.length > 0 || report.deepExtras.pm2Apps.length > 0) && (
                  <div className="ex-deep">
                    {report.deepExtras.proxyHosts.length > 0 && (
                      <p className="ex-deep-line"><b>Rotas de proxy</b><span>{report.deepExtras.proxyHosts.slice(0, 6).join(' · ')}</span></p>
                    )}
                    {report.deepExtras.composeFiles.length > 0 && (
                      <p className="ex-deep-line"><b>Arquivos Compose</b><span>{report.deepExtras.composeFiles.length} encontrado(s)</span></p>
                    )}
                    {report.deepExtras.pm2Apps.length > 0 && (
                      <p className="ex-deep-line"><b>Aplicações PM2</b><span>{report.deepExtras.pm2Apps.slice(0, 6).join(' · ')}</span></p>
                    )}
                  </div>
                )}

                <footer className="ex-foot">
                  <span className="ex-meta">
                    {report.os.split(' ').slice(0, 2).join(' ')}
                    {report.uptime ? ` · ${report.uptime}` : ''}
                    {' · nenhuma senha ou chave foi lida'}
                  </span>
                  <span className="ex-acts">
                    {report.otherProcesses.length > 0 && (
                      <button type="button" className="link" aria-expanded={showOther} onClick={() => setShowOther((v) => !v)}>
                        {showOther ? 'Ocultar outros' : `+${report.otherProcesses.length} outro(s)`}
                      </button>
                    )}
                    {onDigDeeper && depth !== 'deep' && (
                      <button type="button" className="link" disabled={c.probing} onClick={onDigDeeper}>
                        Olhar mais de perto
                      </button>
                    )}
                  </span>
                </footer>

                {showOther && report.otherProcesses.length > 0 && (
                  <ul className="ex-other" aria-label="Outros processos em execução">
                    {report.otherProcesses.map((p, i) => (
                      <li key={`${p.name}-${p.port ?? i}`}>
                        <span className="ex-other-name">{p.name}</span>
                        <span className="ex-other-meta">
                          {p.runtime}{p.port ? ` :${p.port}` : ''}{p.hasEnv ? ' · .env' : ''}
                        </span>
                      </li>
                    ))}
                  </ul>
                )}
              </div>
            )}
          </div>
        </div>
      </div>
    </section>
  );
}
