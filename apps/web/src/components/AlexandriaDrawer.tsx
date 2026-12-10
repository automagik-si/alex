import { useEffect } from 'react';
import type { RoomId } from '../lib/studio';

/**
 * Emblema geométrico discreto da Alexandria: um arco sereno sobre três pilares
 * silenciosos de biblioteca e um ponto dourado aceso.
 */
export function AlexandriaEmblem({ className = 'alex-emblem' }: { className?: string }) {
  return (
    <svg className={className} viewBox="0 0 22 22" fill="none" aria-hidden="true">
      <path d="M4 17.5h14" stroke="currentColor" strokeWidth="1.15" strokeLinecap="round" opacity="0.7" />
      <path d="M5.5 17.5v-6.2a5.5 5.5 0 0 1 11 0v6.2" stroke="currentColor" strokeWidth="1.2" strokeLinecap="round" />
      <path d="M8.6 17.5v-5.2M11 17.5v-5.8M13.4 17.5v-5.2" stroke="currentColor" strokeWidth="1.05" strokeLinecap="round" opacity="0.62" />
      <circle className="is-beacon" cx="11" cy="4.2" r="1.45" />
    </svg>
  );
}

interface RoomDef {
  id: RoomId;
  label: string;
  note: string;
  icon: 'chat' | 'guardiao' | 'datasets' | 'simworld' | 'scorecard';
}

const ROOMS: RoomDef[] = [
  { id: 'conversation', label: 'Conversas', note: 'Fale com o Alex', icon: 'chat' },
  { id: 'guardiao', label: 'Guardião', note: 'Regras de proteção, em linguagem simples', icon: 'guardiao' },
  { id: 'datasets', label: 'Conjuntos de dados', note: 'Conversas limpas, em pastas', icon: 'datasets' },
  { id: 'simworld', label: 'SimWorld', note: 'Conversas simuladas, etapa por etapa', icon: 'simworld' },
  { id: 'scorecard', label: 'Boletim', note: 'Resultados do negócio e da simulação', icon: 'scorecard' },
];

function RoomIcon({ kind }: { kind: RoomDef['icon'] }) {
  switch (kind) {
    case 'chat':
      return (
        <svg className="ico" viewBox="0 0 18 18" aria-hidden="true">
          <path d="M3.5 9a5.5 5.5 0 0 1 11 0c0 3.04-2.46 5.5-5.5 5.5a5.6 5.6 0 0 1-2.4-.54L3.5 14.8l.84-2.85A5.46 5.46 0 0 1 3.5 9Z" />
        </svg>
      );
    case 'guardiao':
      return (
        <svg className="ico" viewBox="0 0 18 18" aria-hidden="true">
          <path d="M9 2.6 14 4.7v4.1c0 3.1-2.1 5.6-5 6.6-2.9-1-5-3.5-5-6.6V4.7L9 2.6Z" />
          <path d="M6.8 9.1 8.4 10.7 11.4 7.5" />
        </svg>
      );
    case 'datasets':
      return (
        <svg className="ico" viewBox="0 0 18 18" aria-hidden="true">
          <path d="M2.75 5.25a1.5 1.5 0 0 1 1.5-1.5h3.1l1.4 1.6h5a1.5 1.5 0 0 1 1.5 1.5v6.4a1.5 1.5 0 0 1-1.5 1.5H4.25a1.5 1.5 0 0 1-1.5-1.5v-8Z" />
        </svg>
      );
    case 'simworld':
      return (
        <svg className="ico" viewBox="0 0 18 18" aria-hidden="true">
          <circle cx="5.4" cy="9" r="2.6" />
          <circle cx="12.6" cy="9" r="2.6" />
          <path d="M8 9h2" strokeDasharray="1 1.5" />
        </svg>
      );
    case 'scorecard':
      return (
        <svg className="ico" viewBox="0 0 18 18" aria-hidden="true">
          <path d="M3.2 12.6a6.2 6.2 0 1 1 11.6 0" />
          <path d="M9 11.5l2.7-3.4" />
          <circle className="is-solid" cx="9" cy="11.5" r="1.2" />
        </svg>
      );
  }
}

export interface AlexandriaDrawerProps {
  open: boolean;
  room: RoomId;
  datasetCount: number;
  guardPendingCount?: number;
  activeVersion: string | null;
  vaultReady: boolean;
  onSelect: (room: RoomId) => void;
  onClose: () => void;
}

export function AlexandriaDrawer({
  open,
  room,
  datasetCount,
  guardPendingCount = 0,
  activeVersion,
  vaultReady,
  onSelect,
  onClose,
}: AlexandriaDrawerProps) {
  useEffect(() => {
    if (!open) return;
    const onKey = (e: KeyboardEvent) => {
      if (e.key === 'Escape') onClose();
    };
    document.addEventListener('keydown', onKey);
    return () => document.removeEventListener('keydown', onKey);
  }, [open, onClose]);

  return (
    <>
      <div
        className={open ? 'nav-veil is-open' : 'nav-veil'}
        aria-hidden={!open}
        onClick={onClose}
      />
      <aside
        id="alexandria-menu"
        className={open ? 'nav-drawer is-open' : 'nav-drawer'}
        aria-label="Salas da Alexandria"
        inert={!open}
      >
        <header className="nav-head">
          <span className="nav-brand">
            <AlexandriaEmblem />
            <span>Alexandria</span>
          </span>
          <button type="button" className="nav-close" aria-label="Fechar menu" onClick={onClose}>
            <svg className="ico" viewBox="0 0 16 16" aria-hidden="true">
              <path d="M4.2 4.2l7.6 7.6M11.8 4.2l-7.6 7.6" />
            </svg>
          </button>
        </header>

        <nav className="nav-list" aria-label="Salas">
          {ROOMS.map((item) => {
            const active = room === item.id;
            const badge =
              item.id === 'guardiao' && guardPendingCount > 0
                ? String(guardPendingCount)
                : item.id === 'datasets' && datasetCount > 0
                  ? String(datasetCount)
                  : item.id === 'scorecard' && activeVersion
                    ? activeVersion
                    : null;
            return (
              <button
                key={item.id}
                type="button"
                className={active ? 'nav-item is-active' : 'nav-item'}
                aria-current={active ? 'page' : undefined}
                onClick={() => {
                  onSelect(item.id);
                  onClose();
                }}
              >
                <span className="nav-ico"><RoomIcon kind={item.icon} /></span>
                <span className="nav-copy">
                  <span className="nav-label">
                    {item.label}
                    {badge && <span className="nav-badge">{badge}</span>}
                  </span>
                  <span className="nav-note">{item.note}</span>
                </span>
                {active && <i className="seed" aria-hidden="true" />}
              </button>
            );
          })}
        </nav>

        <footer className="nav-foot">
          <span className="nav-foot-dot" data-ready={vaultReady ? '' : undefined} aria-hidden="true" />
          <span>{vaultReady ? 'Cofre privado protegido neste dispositivo' : 'Tudo permanece privado neste dispositivo'}</span>
        </footer>
      </aside>
    </>
  );
}
