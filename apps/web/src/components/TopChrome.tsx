import { useEffect, useRef, useState } from 'react';
import type { RuntimeStatus } from '../lib/runtime';
import type { RoomId } from '../lib/studio';
import { AlexandriaEmblem } from './AlexandriaDrawer';
import { BracesIcon, MoonIcon, SunIcon } from './icons';

export type Theme = 'night' | 'day';

function uptime(seconds: number): string {
  if (seconds < 60) return `${Math.floor(seconds)}s`;
  if (seconds < 3600) return `${Math.floor(seconds / 60)}m ${Math.floor(seconds % 60)}s`;
  if (seconds < 86400) return `${Math.floor(seconds / 3600)}h ${Math.floor((seconds % 3600) / 60)}m`;
  return `${Math.floor(seconds / 86400)}d ${Math.floor((seconds % 86400) / 3600)}h`;
}

interface StatusProps {
  runtime: RuntimeStatus;
  started: boolean;
  /** O que o Alex está fazendo neste instante. */
  doing: string;
  /** Nome ativo da identidade (`alex.identity.v1`, padrão "Alex"). */
  identityName?: string;
}

function Status({ runtime, started, doing, identityName = 'Alex' }: StatusProps) {
  const [open, setOpen] = useState(false);
  const ref = useRef<HTMLDivElement>(null);

  useEffect(() => {
    if (!open) return;
    const onDown = (e: PointerEvent) => { if (!ref.current?.contains(e.target as Node)) setOpen(false); };
    const onKey = (e: KeyboardEvent) => { if (e.key === 'Escape') setOpen(false); };
    document.addEventListener('pointerdown', onDown);
    document.addEventListener('keydown', onKey);
    return () => {
      document.removeEventListener('pointerdown', onDown);
      document.removeEventListener('keydown', onKey);
    };
  }, [open]);

  const up = runtime.state === 'live' || runtime.state === 'degraded';
  const statePt =
    runtime.state === 'live'
      ? 'ativo'
      : runtime.state === 'degraded'
        ? 'parcial'
        : runtime.state === 'connecting'
          ? 'conectando'
          : 'desconectado';
  const where = up ? runtime.health.gen_id : runtime.state === 'connecting' ? 'despertando' : 'motor desconectado';
  const summary = up ? `Motor ${statePt}, geração ${runtime.health.gen_id}` : `Motor ${statePt}`;

  return (
    <div className="top-status" data-state={runtime.state} data-docked={started ? '' : undefined} ref={ref}>
      <button type="button" className="status" aria-expanded={open} aria-controls="rt-pop" aria-label={`${summary}. Mostrar detalhes`} onClick={() => setOpen((v) => !v)}>
        <span className="status-seat" data-orb-anchor="dock" aria-hidden="true" />
        <span className="status-dot" aria-hidden="true" />
        <span className="status-text" key={started ? 'docked' : 'arrival'}>
          {started ? <b>{identityName}</b> : <span>Um primeiro começo</span>}
          <span className="status-sub" key={started && doing ? doing : where}>{started && doing ? doing : where}</span>
        </span>
      </button>
      {open && (
        <div className="rt-pop" id="rt-pop" role="status">
          {up ? (
            <dl>
              <dt>Estado</dt><dd className={runtime.state === 'live' ? 'is-ok' : ''}>{runtime.health.status}</dd>
              <dt>Geração</dt><dd>{runtime.health.gen_id}</dd>
              <dt>Início</dt><dd>{runtime.health.boot_id}</dd>
              <dt>Versão</dt><dd>{runtime.health.repo_commit}</dd>
              <dt>Ativo há</dt><dd>{uptime(runtime.health.uptime_s)}</dd>
              <dt>Latência</dt><dd>{runtime.latencyMs} ms</dd>
            </dl>
          ) : (
            <dl>
              <dt>Estado</dt><dd className={runtime.state === 'offline' ? 'is-bad' : ''}>{statePt}</dd>
              {runtime.state === 'offline' && <><dt>Motivo</dt><dd>{runtime.reason}</dd></>}
            </dl>
          )}
          <p className="rt-foot">GET /_alex/healthz · a cada 5s</p>
        </div>
      )}
    </div>
  );
}

const STUDIO_TABS: Array<{ id: RoomId; label: string; short?: string }> = [
  { id: 'guardiao', label: 'Guardião' },
  { id: 'datasets', label: 'Conjuntos de dados', short: 'Dados' },
  { id: 'simworld', label: 'SimWorld' },
  { id: 'scorecard', label: 'Boletim' },
];

interface TopChromeProps extends StatusProps {
  room: RoomId;
  activeVersion: string | null;
  menuOpen: boolean;
  onToggleMenu: () => void;
  onSelectRoom: (room: RoomId) => void;
  streamOpen: boolean;
  onToggleStream: () => void;
  theme: Theme;
  onToggleTheme: () => void;
  activeJobsCount?: number;
  jobsOpen?: boolean;
  onToggleJobs?: () => void;
  onOpenIdentity?: () => void;
  /** When false (e.g. Curator everyday workspace), hides technical JSON stream & Studio chrome. */
  allowTechnicalChrome?: boolean;
}

/** A linha do topo: emblema da Alexandria, estado do motor ou as salas do estúdio, e o seletor de tema. */
export function TopChrome({
  runtime,
  started,
  doing,
  identityName = 'Alex',
  room,
  activeVersion,
  menuOpen,
  onToggleMenu,
  onSelectRoom,
  streamOpen,
  onToggleStream,
  theme,
  onToggleTheme,
  activeJobsCount = 0,
  jobsOpen = false,
  onToggleJobs,
  onOpenIdentity,
  allowTechnicalChrome = true,
}: TopChromeProps) {
  const other = theme === 'day' ? 'Noite' : 'Dia';
  const inStudio = allowTechnicalChrome && room !== 'conversation';

  return (
    <header className="top" data-studio={inStudio ? '' : undefined}>
      {allowTechnicalChrome ? (
        <button
          type="button"
          className="wordmark alex-menu-btn"
          aria-expanded={menuOpen}
          aria-controls="alexandria-menu"
          aria-label={menuOpen ? 'Fechar salas da Alexandria' : 'Abrir salas da Alexandria'}
          title="Salas da Alexandria"
          onClick={onToggleMenu}
        >
          <AlexandriaEmblem />
          <span>{identityName}</span>
          {inStudio && activeVersion && <em className="wordmark-room">{activeVersion}</em>}
        </button>
      ) : (
        <span className="wordmark">
          <AlexandriaEmblem />
          <span>{identityName}</span>
        </span>
      )}

      {inStudio ? (
        <nav className="studio-tabs" aria-label="Salas do estúdio">
          {STUDIO_TABS.map((tab) => {
            const on = room === tab.id;
            return (
              <button
                key={tab.id}
                type="button"
                className="studio-tab"
                aria-current={on ? 'page' : undefined}
                aria-label={tab.label}
                onClick={() => onSelectRoom(tab.id)}
              >
                <span className={tab.short ? 'studio-tab-long' : undefined}>{tab.label}</span>
                {tab.short && <span className="studio-tab-short">{tab.short}</span>}
              </button>
            );
          })}
        </nav>
      ) : (
        <Status runtime={runtime} started={started} doing={doing} identityName={identityName} />
      )}

      <div className="top-tools">
        {onOpenIdentity && (
          <button
            type="button"
            className="tool rfc-identity-btn"
            title="Editor avançado de identidade (nome, paleta, pet e voz)"
            aria-label="Editor avançado de identidade"
            onClick={onOpenIdentity}
          >
            <span className="rfc-identity-dot" aria-hidden="true" />
            <span className="wide">Editor avançado</span>
          </button>
        )}
        {onToggleJobs && (
          <button
            type="button"
            className={`tool rfc-jobs-pill ${activeJobsCount > 0 ? 'has-active' : ''}`}
            aria-pressed={jobsOpen}
            aria-controls="rfc-jobs-drawer"
            title="Jobs em andamento e agentes de código"
            onClick={onToggleJobs}
          >
            <span className="rfc-jobs-dot" aria-hidden="true" />
            <span>Jobs</span>
            {activeJobsCount > 0 && <strong className="rfc-jobs-count">· {activeJobsCount}</strong>}
          </button>
        )}
        {allowTechnicalChrome && room === 'conversation' && (
          <button
            type="button"
            className="tool stream-toggle"
            aria-pressed={streamOpen}
            aria-controls="stream"
            title="Mostrar fluxo de alterações (J)"
            onClick={onToggleStream}
          >
            <BracesIcon />
            <span className="wide">Fluxo JSON</span>
          </button>
        )}
        <button
          type="button"
          className="tool theme-sw"
          aria-label={`Alternar para o tema ${other}`}
          title={`Tema ${other}`}
          onClick={onToggleTheme}
        >
          {theme === 'day' ? <MoonIcon /> : <SunIcon />}
        </button>
      </div>
    </header>
  );
}
