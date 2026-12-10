import { useEffect, useId, useState } from 'react';
import type { ToolRow } from '../jsonRender/specs';
import { TuneIcon } from './icons';

export interface ToolCallCardProps {
  tool: string;
  status: 'running' | 'done' | 'error';
  title: string;
  args: { plugins: string[]; origin: string | null; sources: string[] };
  plugins: ToolRow[];
  elapsedMs: number | null;
  error: string | null;
  collapsed: boolean;
}

const plural = (n: number, one: string, many = `${one}s`) => `${n} ${n === 1 ? one : many}`;
const ms = (n: number) => `${Math.max(1, Math.round(n))} ms`;
const shortName = (name: string) => name.replace(/ (?:Sandbox|Skill)$/, '');

function callJson({ tool, args, plugins, elapsedMs, status, error }: ToolCallCardProps): string {
  const result = status === 'error'
    ? { ok: false, error }
    : {
        ok: status === 'done',
        elapsedMs,
        enabled: plugins.map(({ id, name, kind, status: s, sizeLabel, elapsedMs: t, detail }) => ({ id, name, kind, status: s, sizeLabel, elapsedMs: t, detail })),
      };
  return JSON.stringify({ tool, args: { plugins: args.plugins, origin: args.origin ?? undefined, sources: args.sources }, result }, null, 2);
}

export function ToolCallCardView(props: ToolCallCardProps) {
  const { tool, status, title, args, plugins, elapsedMs, error, collapsed } = props;
  const bodyId = useId();
  const callId = useId();
  const [open, setOpen] = useState(!collapsed);
  const [inspect, setInspect] = useState(false);

  useEffect(() => {
    setOpen(!collapsed);
    if (collapsed) setInspect(false);
  }, [collapsed]);

  const running = status === 'running';
  const failed = status === 'error';
  const count = plugins.filter((p) => p.kind === 'plugin').length;
  const skills = plugins.length - count;
  const tally = [count ? plural(count, 'módulo') : null, skills ? plural(skills, 'habilidade') : null].filter(Boolean).join(' + ') || 'ativando';
  const badge = running ? 'Em execução' : failed ? 'Sem ajuste' : `Ativo · ${tally}${elapsedMs !== null ? ` · ${ms(elapsedMs)}` : ''}`;
  const expanded = open && !running;

  return (
    <section className="tc" data-status={status} data-open={expanded ? '' : undefined} aria-label={`Chamada de ferramenta · ${tool}`} aria-busy={running || undefined}>
      <header className="tc-head">
        <span className="tc-icon" aria-hidden="true">{running ? <i className="tc-orb" /> : <TuneIcon />}</span>
        <code className="tc-tool">{tool}</code>
        <span className="tc-badge" role="status">{badge}</span>
        {!running && (
          <button type="button" className="link tc-toggle" aria-expanded={expanded} aria-controls={bodyId} onClick={() => { setOpen((v) => !v); setInspect(false); }}>
            {expanded ? 'Recolher' : 'Expandir'}
          </button>
        )}
      </header>

      {running && (
        <div className="tc-run">
          <p className="tc-title"><span className="bt-shimmer">{title}…</span></p>
          <p className="tc-plan" aria-label="Módulos planejados">
            {args.plugins.map((id) => <span key={id}>{id}</span>)}
          </p>
        </div>
      )}

      <div className={expanded ? 'fold' : 'fold is-closed'} id={bodyId} inert={!expanded}>
        <div className="fold-in">
          <div className="tc-body">
            {failed && <p className="desk-note is-bad">{error || 'O motor não respondeu.'} A conexão continua funcionando.</p>}
            {plugins.length > 0 && (
              <ol className="tc-rows" aria-label="Módulos ativados">
                {plugins.map((p) => (
                  <li key={p.id} className="tc-row" data-status={p.status} title={p.reason}>
                    <i className="tc-dot" aria-hidden="true" />
                    <b className="tc-name">{shortName(p.name)}</b>
                    <span className="tc-tag">{p.kind === 'skill' ? 'habilidade · ' : ''}{p.sizeLabel} · {ms(p.elapsedMs)}</span>
                  </li>
                ))}
              </ol>
            )}
            <footer className="tc-foot">
              <button type="button" className="link" aria-expanded={inspect} aria-controls={callId} onClick={() => setInspect((v) => !v)}>
                {inspect ? 'Ocultar chamada' : 'Inspecionar chamada'}
              </button>
              <span className="tc-meta">
                {args.origin && <span>{args.origin}</span>}
                <span>{plural(args.sources.length, 'fonte')}</span>
                <span>somente leitura</span>
              </span>
            </footer>
            <div className={inspect ? 'fold' : 'fold is-closed'} id={callId} inert={!inspect}>
              <div className="fold-in">
                <pre className="tc-json" tabIndex={inspect ? 0 : -1} aria-label="Chamada estruturada da ferramenta">{callJson(props)}</pre>
              </div>
            </div>
          </div>
        </div>
      </div>
    </section>
  );
}
