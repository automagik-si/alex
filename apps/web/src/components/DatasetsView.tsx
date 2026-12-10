import { useCallback, useEffect, useMemo, useState } from 'react';
import {
  createDatasetFolder,
  datasetDownloadUrl,
  fetchDatasetPreview,
  fetchDatasets,
  moveDatasetFolder,
  type DatasetFolder,
  type DatasetPreviewItem,
  type DatasetRecord,
} from '../lib/studio';
import { RedactedText } from './RedactedText';

const fmtInt = (n: number): string => n.toLocaleString('pt-BR');

function fmtBytes(bytes: number): string {
  if (bytes <= 0) return '';
  if (bytes < 1024) return `${bytes} B`;
  if (bytes < 1024 * 1024) return `${(bytes / 1024).toFixed(0)} KB`;
  return `${(bytes / (1024 * 1024)).toFixed(1)} MB`;
}

function fmtDate(iso: string): string {
  try {
    const d = new Date(iso);
    if (Number.isNaN(d.getTime())) return iso.slice(0, 10);
    return d.toLocaleDateString('pt-BR', { day: '2-digit', month: 'short' });
  } catch {
    return iso.slice(0, 10);
  }
}

const BUCKET_PT: Record<string, string> = {
  multiday_followup: 'Acompanhamento em vários dias',
  deep_closing: 'Conclusão de proposta',
  mid_funnel_objection: 'Dúvidas e objeções',
  multimodal_media: 'Áudio e mídia',
  short_drop: 'Encerramento rápido',
  outros: 'Outros',
};

function humanizeBucket(raw: string): string {
  if (BUCKET_PT[raw]) return BUCKET_PT[raw];
  return raw
    .trim()
    .replace(/[_-]+/g, ' ')
    .replace(/\s+/g, ' ')
    .replace(/^\w/, (c) => c.toUpperCase());
}

function fmtGapPt(gapSec: number | undefined, idx: number): string {
  if (idx === 0 || gapSec === undefined || gapSec === null || !Number.isFinite(gapSec) || gapSec <= 0) {
    return 'início';
  }
  const s = Math.round(gapSec);
  if (s < 60) return `+${s}s`;
  const m = Math.floor(s / 60);
  if (m < 60) return `+${m} min`;
  const h = Math.floor(m / 60);
  if (h < 24) {
    const remM = m % 60;
    return remM > 0 ? `+${h}h ${remM}m` : `+${h}h`;
  }
  const d = Math.floor(h / 24);
  const remH = h % 24;
  if (d >= 7) return `+${d} dias`;
  return remH > 0 ? `+${d}d ${remH}h` : `+${d} ${d === 1 ? 'dia' : 'dias'}`;
}

export interface DatasetsViewProps {
  onCountChange?: (count: number) => void;
  onPracticeRun?: (runId: string, epId?: string | null) => void;
}

export function DatasetsView({ onCountChange, onPracticeRun }: DatasetsViewProps) {
  const [folders, setFolders] = useState<DatasetFolder[]>([]);
  const [datasets, setDatasets] = useState<DatasetRecord[]>([]);
  const [activeFolder, setActiveFolder] = useState<string>('all');
  const [loading, setLoading] = useState(true);

  const [addingFolder, setAddingFolder] = useState(false);
  const [newFolderName, setNewFolderName] = useState('');
  const [folderError, setFolderError] = useState<string | null>(null);
  const [movingId, setMovingId] = useState<string | null>(null);

  // Leitor fechado por padrão (sem auto-abertura para não prender o botão Fechar)
  const [selectedId, setSelectedId] = useState<string | null>(null);
  const [previewItems, setPreviewItems] = useState<DatasetPreviewItem[]>([]);
  const [previewBuckets, setPreviewBuckets] = useState<Record<string, number>>({});
  const [activeBucket, setActiveBucket] = useState<string>('all');
  const [activeItemIdx, setActiveItemIdx] = useState<number>(0);
  const [previewLoading, setPreviewLoading] = useState(false);

  const load = useCallback(async () => {
    try {
      const res = await fetchDatasets();
      setFolders(res.folders);
      setDatasets(res.datasets);
      onCountChange?.(res.datasets.length);
    } finally {
      setLoading(false);
    }
  }, [onCountChange]);

  useEffect(() => {
    void load();
  }, [load]);

  const filteredDatasets = useMemo(() => {
    if (activeFolder === 'all') return datasets;
    return datasets.filter((d) => d.folderId === activeFolder);
  }, [activeFolder, datasets]);

  const selectedDataset = useMemo(
    () => datasets.find((d) => d.id === selectedId) ?? null,
    [datasets, selectedId],
  );

  const filteredItems = useMemo(() => {
    if (activeBucket === 'all') return previewItems;
    return previewItems.filter((it) => it.bucket === activeBucket);
  }, [activeBucket, previewItems]);

  const activeItem = filteredItems[Math.min(activeItemIdx, Math.max(0, filteredItems.length - 1))] ?? null;

  const closeReader = () => {
    setSelectedId(null);
    setPreviewItems([]);
    setPreviewBuckets({});
    setActiveBucket('all');
    setActiveItemIdx(0);
  };

  const openReader = async (id: string) => {
    if (selectedId === id) {
      closeReader();
      return;
    }
    setSelectedId(id);
    setPreviewLoading(true);
    setActiveBucket('all');
    setActiveItemIdx(0);
    try {
      const res = await fetchDatasetPreview(id);
      setPreviewItems(res.items);
      setPreviewBuckets(res.buckets);
    } finally {
      setPreviewLoading(false);
    }
  };

  const handleCreateFolder = async (e: React.FormEvent) => {
    e.preventDefault();
    const trimmed = newFolderName.trim();
    if (!trimmed) return;
    setFolderError(null);
    try {
      const res = await createDatasetFolder(trimmed);
      setFolders(res.folders);
      setActiveFolder(res.folder.id);
      setNewFolderName('');
      setAddingFolder(false);
    } catch (err) {
      setFolderError(err instanceof Error ? err.message : 'Não foi possível criar a pasta.');
    }
  };

  const handleMove = async (datasetId: string, nextFolderId: string) => {
    setMovingId(datasetId);
    try {
      await moveDatasetFolder(datasetId, nextFolderId);
      setDatasets((all) => all.map((d) => (d.id === datasetId ? { ...d, folderId: nextFolderId } : d)));
    } finally {
      setMovingId(null);
    }
  };

  return (
    <section className="studio-view" aria-label="Conjuntos de dados">
      <div className="studio-in ds-clean-in">
        <header className="ds-top">
          <div>
            <p className="studio-kicker">Alexandria · Conjuntos de dados</p>
            <h1 className="studio-title">Conjuntos de dados</h1>
          </div>

          <div className="folder-bar" role="group" aria-label="Pastas de conjuntos de dados">
            <button
              type="button"
              aria-pressed={activeFolder === 'all'}
              className={activeFolder === 'all' ? 'folder-pill is-on' : 'folder-pill'}
              onClick={() => setActiveFolder('all')}
            >
              <span>Todas</span>
              <i>{datasets.length}</i>
            </button>
            {folders.map((f) => {
              const count = datasets.filter((d) => d.folderId === f.id).length;
              const on = activeFolder === f.id;
              return (
                <button
                  key={f.id}
                  type="button"
                  aria-pressed={on}
                  className={on ? 'folder-pill is-on' : 'folder-pill'}
                  onClick={() => setActiveFolder(f.id)}
                >
                  <span>{f.name}</span>
                  <i>{count}</i>
                </button>
              );
            })}
            {!addingFolder ? (
              <button type="button" className="folder-add" onClick={() => setAddingFolder(true)}>
                + Pasta
              </button>
            ) : (
              <form className="folder-form" onSubmit={handleCreateFolder}>
                <input
                  type="text"
                  value={newFolderName}
                  maxLength={32}
                  placeholder="Nome da pasta…"
                  aria-label="Nome da nova pasta"
                  autoFocus
                  onChange={(e) => setNewFolderName(e.target.value)}
                />
                <button type="submit" className="folder-save" disabled={!newFolderName.trim()}>Criar</button>
                <button
                  type="button"
                  className="link"
                  onClick={() => {
                    setAddingFolder(false);
                    setFolderError(null);
                  }}
                >
                  Cancelar
                </button>
              </form>
            )}
          </div>
        </header>
        {folderError && <p className="desk-note is-bad">{folderError}</p>}

        {loading ? (
          <div className="ds-empty-card">
            <p>Carregando conjuntos de dados…</p>
          </div>
        ) : filteredDatasets.length === 0 ? (
          <div className="ds-empty-card">
            <h2>Nenhum conjunto limpo aqui ainda</h2>
            <p>Conecte uma fonte de dados em Conversas para ler e proteger sua primeira amostra privada.</p>
          </div>
        ) : (
          <div className="ds-cards">
            {filteredDatasets.map((item) => {
              const isOpen = selectedId === item.id;
              const bucketEntries = Object.entries(item.buckets);
              const sizeStr = fmtBytes(item.fileSizeBytes);
              const statusText =
                item.status === 'ready'
                  ? 'Limpo'
                  : item.status === 'paused'
                    ? 'Pausado'
                    : item.status === 'stopped'
                      ? 'Interrompido'
                      : 'Lendo';
              return (
                <article key={item.id} className={isOpen ? 'ds-card is-open' : 'ds-card'}>
                  <div className="ds-card-main">
                    <div className="ds-card-title-row">
                      <h2>{item.title}</h2>
                      <span className={item.status === 'ready' ? 'ds-status is-ok' : 'ds-status'}>
                        {statusText}
                      </span>
                      <span className="ds-meta-dot">
                        {fmtDate(item.createdAt)} · {item.sourceLabel}
                        {sizeStr ? ` · ${sizeStr}` : ''}
                      </span>
                    </div>

                    <div className="ds-card-nums">
                      <span>
                        <b>{fmtInt(item.fileRowCount || item.cleanSaved)}</b> conversas limpas
                      </span>
                      {item.conversations > (item.fileRowCount || item.cleanSaved) && (
                        <span>
                          <b>{fmtInt(item.conversations)}</b> analisadas
                        </span>
                      )}
                      <span>
                        <b>{fmtInt(item.detailsRemoved)}</b> dados pessoais protegidos
                      </span>
                      {item.heldBack > 0 && (
                        <span>
                          <b>{fmtInt(item.heldBack)}</b> retidos
                        </span>
                      )}
                    </div>

                    {bucketEntries.length > 0 && (
                      <div className="ds-buckets">
                        {bucketEntries.map(([b, cnt]) => (
                          <span key={b} className="ds-bucket-tag">
                            {humanizeBucket(b)} <i>{cnt}</i>
                          </span>
                        ))}
                      </div>
                    )}
                  </div>

                  <div className="ds-card-acts">
                    <select
                      className="ds-folder-select"
                      aria-label={`Pasta de ${item.title}`}
                      value={item.folderId}
                      disabled={movingId === item.id}
                      onChange={(e) => void handleMove(item.id, e.target.value)}
                    >
                      {folders.map((f) => (
                        <option key={f.id} value={f.id}>{f.name}</option>
                      ))}
                    </select>

                    {item.filePath && (
                      <button
                        type="button"
                        className={isOpen ? 'ds-act-btn is-on' : 'ds-act-btn'}
                        onClick={() => void openReader(item.id)}
                      >
                        {isOpen ? 'Fechar conversas' : 'Ver conversas'}
                      </button>
                    )}

                    {item.simRunId && (
                      <button
                        type="button"
                        className="ds-act-btn is-primary"
                        onClick={() => onPracticeRun?.(item.simRunId!)}
                      >
                        SimWorld →
                      </button>
                    )}

                    {item.filePath && (
                      <a
                        className="ds-act-btn"
                        href={datasetDownloadUrl(item.id)}
                        download
                        title={`Baixar ${item.title} (.jsonl)`}
                      >
                        Baixar
                      </a>
                    )}
                  </div>
                </article>
              );
            })}
          </div>
        )}

        {/* Leitor acolhedor em estilo diálogo Alexandria (fechado por padrão) */}
        {selectedDataset && (
          <section className="ds-reader" aria-label={`Conversas limpas em ${selectedDataset.title}`}>
            <header className="ds-reader-head">
              <div className="ds-reader-filters" role="tablist" aria-label="Filtrar por categoria descoberta">
                <button
                  type="button"
                  role="tab"
                  aria-selected={activeBucket === 'all'}
                  className={activeBucket === 'all' ? 'folder-pill is-on' : 'folder-pill'}
                  onClick={() => {
                    setActiveBucket('all');
                    setActiveItemIdx(0);
                  }}
                >
                  <span>Todas</span>
                  <i>{previewItems.length}</i>
                </button>
                {Object.entries(previewBuckets).map(([b, cnt]) => {
                  const on = activeBucket === b;
                  return (
                    <button
                      key={b}
                      type="button"
                      role="tab"
                      aria-selected={on}
                      className={on ? 'folder-pill is-on' : 'folder-pill'}
                      onClick={() => {
                        setActiveBucket(b);
                        setActiveItemIdx(0);
                      }}
                    >
                      <span>{humanizeBucket(b)}</span>
                      <i>{cnt}</i>
                    </button>
                  );
                })}
              </div>

              <div className="ds-reader-head-acts">
                {selectedDataset.simRunId && activeItem && (
                  <button
                    type="button"
                    className="link"
                    onClick={() => {
                      const origIdx = previewItems.findIndex((x) => x.id === activeItem.id);
                      const epId =
                        origIdx >= 0
                          ? `live-${selectedDataset.id}-ep-${String(origIdx + 1).padStart(2, '0')}`
                          : null;
                      onPracticeRun?.(selectedDataset.simRunId!, epId);
                    }}
                  >
                    Treinar esta conversa no SimWorld →
                  </button>
                )}
                <button type="button" className="ds-act-btn" onClick={closeReader}>
                  Fechar
                </button>
              </div>
            </header>

            {previewLoading ? (
              <p className="batch-empty">Abrindo amostra protegida…</p>
            ) : filteredItems.length === 0 ? (
              <p className="batch-empty">Nenhuma conversa nesta categoria.</p>
            ) : (
              <div className="ds-reader-body">
                <ul className="ds-reader-list" aria-label="Conversas">
                  {filteredItems.map((it, idx) => {
                    const on = idx === activeItemIdx;
                    return (
                      <li key={it.id}>
                        <button
                          type="button"
                          className={on ? 'ds-list-item is-on' : 'ds-list-item'}
                          onClick={() => setActiveItemIdx(idx)}
                        >
                          <span className="ds-list-title">{it.title}</span>
                          <span className="ds-list-meta">
                            {it.bucketLabel ? `${it.bucketLabel} · ` : ''}
                            {it.turns} turnos
                            {it.detailsRemoved > 0 ? ` · ${it.detailsRemoved} protegido${it.detailsRemoved === 1 ? '' : 's'}` : ''}
                          </span>
                        </button>
                      </li>
                    );
                  })}
                </ul>

                {activeItem && (
                  <div className="ds-transcript">
                    <div className="ds-transcript-head">
                      <div>
                        <h3>{activeItem.title}</h3>
                        <span>
                          {activeItem.bucketLabel ? `${activeItem.bucketLabel} · ` : ''}
                          {activeItem.turns} turnos
                          {activeItem.detailsRemoved > 0
                            ? ` · ${activeItem.detailsRemoved} dado${activeItem.detailsRemoved === 1 ? '' : 's'} pesso${activeItem.detailsRemoved === 1 ? 'al' : 'ais'} mascarado${activeItem.detailsRemoved === 1 ? '' : 's'}`
                            : ''}
                        </span>
                      </div>
                    </div>

                    <ol className="ds-chat-stream" aria-label="Mensagens da conversa">
                      {activeItem.messages.map((m, i) => {
                        const gapLabel = fmtGapPt(m.gapSec, i);
                        if (m.role === 'tool') {
                          return (
                            <li key={i} className="ds-msg-row is-tool">
                              <div className="ds-msg-tool-pill">
                                <span className="ds-msg-tool-tag">Verificação · {gapLabel}</span>
                                <p><RedactedText text={m.text} /></p>
                              </div>
                            </li>
                          );
                        }
                        const isAlex = m.role === 'alex';
                        return (
                          <li key={i} className={`ds-msg-row ${isAlex ? 'is-alex' : 'is-person'}`}>
                            <div className={`ds-chat-bubble ${isAlex ? 'is-alex' : 'is-person'}`}>
                              <div className="ds-chat-meta">
                                <span className="ds-chat-who">{isAlex ? 'Alex' : 'Cliente'}</span>
                                <span className="ds-chat-time">{gapLabel}</span>
                              </div>
                              <p className="ds-chat-text">
                                <RedactedText text={m.text} />
                              </p>
                            </div>
                          </li>
                        );
                      })}
                    </ol>
                  </div>
                )}
              </div>
            )}
          </section>
        )}
      </div>
    </section>
  );
}
