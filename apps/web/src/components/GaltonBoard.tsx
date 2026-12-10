import { Fragment, useMemo, useState, type CSSProperties } from 'react';
import {
  fmtPtMoneyMinor,
  graphAt,
  type ForkReason,
  type GaltonRunLike,
  type GraphBin,
  type GraphFork,
  type GraphNode,
  type OntologyGraph,
} from '../lib/job60Contract';
import type { Episode, SimRun, Turn } from '../lib/simworldContract';

/** Linhas fixas da matriz; as demais vêm de `graph.lanes`. */
const ROW_MAIN = '@main';
const ROW_STALLED = '@stalled';
const CELL_LIMIT = 3;

export type BoardView = 'matrix' | 'cascade';

type CardState = 'active' | 'finished' | 'exited' | 'paused' | 'returned';

interface BoardCard {
  epId: string;
  who: string;
  line: string;
  rowId: string;
  nodeId: string;
  state: CardState;
  failed: boolean;
  chip: string | null;
  /** O texto do chip veio da API (motivo declarado no grafo)? */
  chipIsContent: boolean;
  binId: string | null;
}

interface BoardRow {
  id: string;
  label: string;
  kind: 'main' | 'lane' | 'stalled';
  total: number;
  failed: number;
}

export interface BoardJar {
  bin: GraphBin;
  n: number;
  failed: number;
  share: number;
  episodeIds: string[];
  valueLabel: string | null;
  prev: { version: string; share: number } | null;
}

export interface BoardModel {
  rows: BoardRow[];
  cells: Map<string, BoardCard[]>;
  columnTotals: Map<string, number>;
  jars: BoardJar[];
  total: number;
  showPct: boolean;
}

const cellKey = (rowId: string, nodeId: string) => `${rowId}|${nodeId}`;

function toGaltonRun(run: SimRun): GaltonRunLike {
  return {
    run_id: run.run_id,
    personas: run.personas.map((p) => ({ persona_id: p.persona_id, display_name: p.display_name })),
    episodes: run.episodes.map((ep) => ({
      ep_id: ep.episode_id,
      persona_id: ep.persona_id,
      outcome_id: ep.outcome_id,
      flag: ep.flag,
      start_ms: ep.start_ms,
      end_ms: ep.end_ms,
      value_minor: ep.value_minor,
      turns: ep.turns.map((tr) => ({
        i: tr.i,
        speaker: tr.speaker,
        text: tr.text,
        start_ms: tr.start_ms,
        end_ms: tr.end_ms,
        stage_id: tr.stage_id,
        pos: tr.pos,
        via_fork: tr.via_fork,
        via_reason: tr.via_reason,
        paused: tr.paused,
        fail: Boolean(tr.fail),
        trace: tr.trace,
        offset_s: tr.offset_s,
      })),
    })),
  };
}

interface Walk {
  started: boolean;
  node: string;
  paused: boolean;
  returned: boolean;
  sawFail: boolean;
  last: Turn | null;
  exitFork: GraphFork | null;
  exitReason: ForkReason | null;
}

/** Atributos de uma conversa no instante `t` que o quadro do contrato não carrega por conversa. */
function walkEpisode(
  ep: Episode,
  t: number,
  nodeIndex: Map<string, number>,
  forkById: Map<string, GraphFork>,
  firstNode: string,
): Walk {
  const w: Walk = {
    started: false,
    node: firstNode,
    paused: false,
    returned: false,
    sawFail: false,
    last: null,
    exitFork: null,
    exitReason: null,
  };
  for (const tr of ep.turns) {
    if (tr.start_ms > t) break;
    w.started = true;
    w.last = tr;
    if (tr.fail) w.sawFail = true;
    w.paused = Boolean(tr.paused);
    const pos = tr.pos ?? (nodeIndex.has(tr.stage_id) ? { node: tr.stage_id } : null);
    if (!pos) continue;
    if ('node' in pos) {
      if (pos.node !== w.node && nodeIndex.has(pos.node)) {
        w.returned = (nodeIndex.get(pos.node) ?? 0) < (nodeIndex.get(w.node) ?? 0);
        w.node = pos.node;
      }
    } else {
      w.exitFork = tr.via_fork ? forkById.get(tr.via_fork) ?? null : null;
      w.exitReason = w.exitFork?.reasons?.find((r) => r.id === tr.via_reason) ?? null;
    }
  }
  return w;
}

function median(values: number[]): number | null {
  if (values.length === 0) return null;
  const sorted = [...values].sort((a, b) => a - b);
  const mid = Math.floor(sorted.length / 2);
  return sorted.length % 2 === 1 ? sorted[mid] : (sorted[mid - 1] + sorted[mid]) / 2;
}

function fmtBinValue(bin: GraphBin, raw: number): string {
  const unit = bin.value?.unit;
  if (unit === 'money') return fmtPtMoneyMinor(raw, bin.value?.currency || 'BRL');
  if (unit === 'seconds') return `${Math.round(raw)}s`;
  return String(Math.round(raw));
}

/**
 * O quadro em `t`: cada conversa que já começou ocupa exatamente uma célula
 * (linha × etapa). Quem saiu por uma bifurcação fica na etapa em que saiu.
 */
export function buildBoardModel(run: SimRun, graph: OntologyGraph, t: number): BoardModel {
  const frame = graphAt(toGaltonRun(run), graph, t);
  const nodeIndex = new Map(graph.nodes.map((n, i) => [n.id, i] as const));
  const forkById = new Map(graph.forks.map((f) => [f.id, f] as const));
  const binById = new Map(graph.bins.map((b) => [b.id, b] as const));
  const epById = new Map(run.episodes.map((e) => [e.episode_id, e] as const));
  const personaName = new Map(run.personas.map((p) => [p.persona_id, p.display_name] as const));
  const firstNode = graph.nodes[0]?.id ?? '';
  const lastNode = graph.nodes[graph.nodes.length - 1]?.id ?? '';
  const agentName = run.agent.name;

  const binOf = new Map<string, string>();
  for (const b of frame.bins) for (const id of b.episode_ids) binOf.set(id, b.bin);

  const cells = new Map<string, BoardCard[]>();
  const placed = new Set<string>();

  const place = (epId: string, rowId: string, nodeId: string, state: CardState, w: Walk) => {
    const ep = epById.get(epId);
    if (!ep || placed.has(epId)) return;
    placed.add(epId);
    const binId = binOf.get(epId) ?? null;
    const bin = binId ? binById.get(binId) : undefined;
    const failed =
      w.sawFail || w.exitReason?.attribution === 'agent_gap' || bin?.kind === 'gap' || frame.cards[epId]?.state === 'failed';

    let chip: string | null = null;
    let chipIsContent = false;
    if (state === 'exited') {
      chip = w.exitReason?.label ?? w.exitFork?.label ?? bin?.label ?? null;
      chipIsContent = chip !== null;
    } else if (state === 'finished') {
      if (bin?.value && typeof ep.value_minor === 'number') chip = fmtBinValue(bin, ep.value_minor);
      else {
        chip = bin?.label ?? null;
        chipIsContent = chip !== null;
      }
    } else if (state === 'returned') chip = 'Voltou';
    else if (state === 'paused') chip = 'Parado';
    else chip = w.last?.speaker === 'agent' ? 'Aguardando resposta' : 'Respondendo';

    const lastText = w.last?.text ?? '';
    const line =
      w.sawFail && ep.flag ? ep.flag : w.last?.speaker === 'agent' ? `${agentName}: ${lastText}` : lastText;

    const card: BoardCard = {
      epId,
      who: personaName.get(ep.persona_id) ?? ep.scenario.label,
      line,
      rowId,
      nodeId,
      state,
      failed: Boolean(failed),
      chip,
      chipIsContent,
      binId,
    };
    const key = cellKey(rowId, nodeId);
    const list = cells.get(key);
    if (list) list.push(card);
    else cells.set(key, [card]);
  };

  const walkOf = (epId: string): Walk | null => {
    const ep = epById.get(epId);
    return ep ? walkEpisode(ep, t, nodeIndex, forkById, firstNode) : null;
  };

  // 1. Saídas declaradas: linha da raia, coluna da etapa em que a conversa saiu.
  for (const lane of frame.lanes) {
    for (const [nodeId, entry] of Object.entries(lane.by_node)) {
      for (const epId of entry.episode_ids) {
        const w = walkOf(epId);
        if (w) place(epId, lane.lane, nodeId, 'exited', w);
      }
    }
  }

  // 2. Conversas em curso: fluxo principal, ou paradas / de volta nesta etapa.
  for (const peg of frame.pegs) {
    for (const epId of peg.active) {
      const w = walkOf(epId);
      if (!w || !w.started) continue;
      if (w.paused) place(epId, ROW_STALLED, peg.node, 'paused', w);
      else if (w.returned) place(epId, ROW_STALLED, peg.node, 'returned', w);
      else place(epId, ROW_MAIN, peg.node, 'active', w);
    }
  }

  // 3. Desfechos sem raia: quem concluiu o fluxo fica na última etapa; o resto parou onde estava.
  for (const b of frame.bins) {
    const bin = binById.get(b.bin);
    for (const epId of b.episode_ids) {
      if (placed.has(epId)) continue;
      const w = walkOf(epId);
      if (!w) continue;
      if (bin?.kind === 'won') place(epId, ROW_MAIN, lastNode, 'finished', w);
      else place(epId, ROW_STALLED, w.node, 'paused', w);
    }
  }

  const rowDefs: Array<{ id: string; label: string; kind: BoardRow['kind'] }> = [
    { id: ROW_MAIN, label: 'Fluxo principal', kind: 'main' },
    ...graph.lanes.map((l) => ({ id: l.id, label: l.label, kind: 'lane' as const })),
    { id: ROW_STALLED, label: 'Parado / Voltou', kind: 'stalled' },
  ];

  const columnTotals = new Map<string, number>();
  const rows: BoardRow[] = rowDefs.map((r) => {
    let total = 0;
    let failed = 0;
    for (const n of graph.nodes) {
      const list = cells.get(cellKey(r.id, n.id)) ?? [];
      total += list.length;
      failed += list.filter((c) => c.failed).length;
      columnTotals.set(n.id, (columnTotals.get(n.id) ?? 0) + list.length);
    }
    return { ...r, total, failed };
  });

  const total = run.episodes.length;
  const jars: BoardJar[] = graph.bins.map((bin) => {
    const fb = frame.bins.find((x) => x.bin === bin.id);
    const n = fb?.n ?? 0;
    const med = bin.value && fb?.values ? median(fb.values) : null;
    const prevCount = run.prev_bin_counts?.[bin.id];
    const prevPct = graph.prev_bins?.[bin.id];
    const prev = prevCount
      ? { version: prevCount.version, share: prevCount.total > 0 ? prevCount.count / prevCount.total : 0 }
      : prevPct
        ? { version: prevPct.version, share: prevPct.pct > 1 ? prevPct.pct / 100 : prevPct.pct }
        : null;
    return {
      bin,
      n,
      failed: fb?.agent_gap ?? 0,
      share: total > 0 ? n / total : 0,
      episodeIds: fb?.episode_ids ?? [],
      valueLabel: bin.value && med !== null ? `${bin.value.label} · mediana ${fmtBinValue(bin, med)}` : null,
      prev,
    };
  });

  return { rows, cells, columnTotals, jars, total, showPct: total >= (graph.small_sample_min ?? 30) };
}

/* ────────────────────────────────────────────────────────────────────────── */

interface CardProps {
  card: BoardCard;
  lit: boolean | null;
  selected: boolean;
  onOpen: (epId: string) => void;
}

function ConversationCard({ card, lit, selected, onOpen }: CardProps) {
  return (
    <button
      type="button"
      className="fk-card"
      data-galton-card=""
      data-state={card.state}
      data-failed={card.failed ? '' : undefined}
      data-lit={lit === null ? undefined : lit ? 'on' : 'off'}
      aria-current={selected ? 'true' : undefined}
      onClick={() => onOpen(card.epId)}
    >
      <span className="fk-card-who">
        <span data-content="">{card.who}</span>
        {card.failed && (
          <i className="fk-card-x" role="img" aria-label="Falha do agente">
            ✕
          </i>
        )}
      </span>
      <span className="fk-card-line" data-content="">
        {card.line}
      </span>
      {card.chip && (
        <span className="fk-card-chip" title={card.chip} data-content={card.chipIsContent ? '' : undefined}>
          {card.chip}
        </span>
      )}
    </button>
  );
}

interface CellProps {
  cards: BoardCard[];
  highlight: Set<string> | null;
  selectedEpisodeId: string | null;
  onOpen: (epId: string) => void;
  label: string;
}

function CardStack({ cards, highlight, selectedEpisodeId, onOpen, label }: CellProps) {
  const [open, setOpen] = useState(false);
  const ordered = useMemo(() => {
    if (!highlight) return cards;
    return [...cards].sort((a, b) => Number(highlight.has(b.epId)) - Number(highlight.has(a.epId)));
  }, [cards, highlight]);
  const visible = open ? ordered : ordered.slice(0, CELL_LIMIT);
  const hidden = ordered.length - visible.length;

  return (
    <div className="fk-stack">
      {visible.map((card) => (
        <ConversationCard
          key={card.epId}
          card={card}
          lit={highlight ? highlight.has(card.epId) : null}
          selected={selectedEpisodeId === card.epId}
          onOpen={onOpen}
        />
      ))}
      {(hidden > 0 || open) && ordered.length > CELL_LIMIT && (
        <button
          type="button"
          className="fk-more"
          aria-expanded={open}
          aria-label={open ? `Mostrar menos em ${label}` : `Mostrar mais ${hidden} em ${label}`}
          onClick={() => setOpen((v) => !v)}
        >
          {open ? 'Mostrar menos' : `+${hidden}`}
        </button>
      )}
    </div>
  );
}

function RowMark({ kind }: { kind: BoardRow['kind'] }) {
  if (kind === 'main') {
    return (
      <svg className="fk-row-mark" viewBox="0 0 16 16" aria-hidden="true">
        <path d="M2 8h11M9.5 4.5 13 8l-3.5 3.5" />
      </svg>
    );
  }
  if (kind === 'lane') {
    return (
      <svg className="fk-row-mark" viewBox="0 0 16 16" aria-hidden="true">
        <path d="M2 3v4a3 3 0 0 0 3 3h8M10 6.5 13.5 10 10 13.5" />
      </svg>
    );
  }
  return (
    <svg className="fk-row-mark" viewBox="0 0 16 16" aria-hidden="true">
      <path d="M13 8a5 5 0 1 1-1.6-3.7M13 2.5v2.4h-2.4" />
    </svg>
  );
}

interface BoardProps {
  graph: OntologyGraph;
  model: BoardModel;
  view: BoardView;
  /** Pilha vertical por etapa (telas estreitas). */
  compact: boolean;
  highlight: Set<string> | null;
  selectedEpisodeId: string | null;
  onOpenEpisode: (epId: string) => void;
  onDrill: (subgraphId: string) => void;
}

function ColumnHead({
  node,
  total,
  onDrill,
}: {
  node: GraphNode;
  total: number;
  onDrill: (subgraphId: string) => void;
}) {
  return (
    <div className="fk-col-head">
      <span className="fk-col-label" data-content="">
        {node.label}
      </span>
      <span className="fk-count" aria-label={`${total} conversas`}>
        {total}
      </span>
      {node.subgraph_id && (
        <button
          type="button"
          className="fk-drill"
          aria-label={`Abrir as etapas de ${node.label}`}
          onClick={() => onDrill(node.subgraph_id!)}
        >
          ›
        </button>
      )}
    </div>
  );
}

function Matrix({ graph, model, highlight, selectedEpisodeId, onOpenEpisode, onDrill }: BoardProps) {
  return (
    <div className="fk-scroll" role="region" aria-label="Matriz de conversas por etapa" tabIndex={0}>
      <table className="fk-table" style={{ minWidth: `${148 + graph.nodes.length * 168}px` }}>
        <thead>
          <tr>
            <th scope="col" className="fk-corner">
              <span className="sr-only">Raia</span>
            </th>
            {graph.nodes.map((node) => (
              <th key={node.id} scope="col" data-boundary={node.boundary_before ? '' : undefined}>
                {node.boundary_before && (
                  <span className="fk-boundary" data-content="">
                    {node.boundary_before.label}
                  </span>
                )}
                <ColumnHead node={node} total={model.columnTotals.get(node.id) ?? 0} onDrill={onDrill} />
              </th>
            ))}
          </tr>
        </thead>
        <tbody>
          {model.rows.map((row) => (
            <tr key={row.id} data-row={row.kind} data-empty={row.total === 0 ? '' : undefined}>
              <th scope="row" className="fk-row-head">
                <RowMark kind={row.kind} />
                <span className="fk-row-label" data-content={row.kind === 'lane' ? '' : undefined}>
                  {row.label}
                </span>
                <span className="fk-row-count">
                  {row.total}
                  {row.failed > 0 && (
                    <em aria-label={`${row.failed} com falha do agente`}>
                      {' '}
                      · {row.failed} ✕
                    </em>
                  )}
                </span>
              </th>
              {graph.nodes.map((node) => {
                const cards = model.cells.get(cellKey(row.id, node.id)) ?? [];
                return (
                  <td key={node.id} data-boundary={node.boundary_before ? '' : undefined}>
                    {cards.length > 0 && (
                      <CardStack
                        cards={cards}
                        highlight={highlight}
                        selectedEpisodeId={selectedEpisodeId}
                        onOpen={onOpenEpisode}
                        label={`${row.label}, ${node.label}`}
                      />
                    )}
                  </td>
                );
              })}
            </tr>
          ))}
        </tbody>
      </table>
    </div>
  );
}

/** 390px: uma etapa por bloco, com as raias como seções e um filtro de raia no topo. */
function StageStack({ graph, model, highlight, selectedEpisodeId, onOpenEpisode, onDrill }: BoardProps) {
  const [rowFilter, setRowFilter] = useState<string | null>(null);
  const [closed, setClosed] = useState<Set<string>>(() => new Set());
  const rows = rowFilter ? model.rows.filter((r) => r.id === rowFilter) : model.rows;

  return (
    <div className="fk-stage-stack">
      <div className="fk-lane-tabs" role="group" aria-label="Filtrar por raia">
        <button type="button" className="st-chip" aria-pressed={rowFilter === null} onClick={() => setRowFilter(null)}>
          Todas
        </button>
        {model.rows.map((row) => (
          <button
            key={row.id}
            type="button"
            className="st-chip"
            aria-pressed={rowFilter === row.id}
            onClick={() => setRowFilter((cur) => (cur === row.id ? null : row.id))}
          >
            <span data-content={row.kind === 'lane' ? '' : undefined}>{row.label}</span>
            <span className="st-num">{row.total}</span>
          </button>
        ))}
      </div>

      {graph.nodes.map((node) => {
        const sections = rows
          .map((row) => ({ row, cards: model.cells.get(cellKey(row.id, node.id)) ?? [] }))
          .filter((s) => s.cards.length > 0);
        const count = sections.reduce((acc, s) => acc + s.cards.length, 0);
        const isOpen = count > 0 && !closed.has(node.id);
        return (
          <Fragment key={node.id}>
            {node.boundary_before && (
              <p className="fk-stage-boundary">
                <span data-content="">{node.boundary_before.label}</span>
              </p>
            )}
            <section className="fk-stage" data-open={isOpen ? '' : undefined} data-empty={count === 0 ? '' : undefined}>
              <header className="fk-stage-head">
                <button
                  type="button"
                  className="fk-stage-toggle"
                  aria-expanded={isOpen}
                  disabled={count === 0}
                  onClick={() =>
                    setClosed((prev) => {
                      const next = new Set(prev);
                      if (next.has(node.id)) next.delete(node.id);
                      else next.add(node.id);
                      return next;
                    })
                  }
                >
                  <span className="fk-col-label" data-content="">
                    {node.label}
                  </span>
                  <span className="fk-count">{count}</span>
                </button>
                {node.subgraph_id && (
                  <button
                    type="button"
                    className="fk-drill"
                    aria-label={`Abrir as etapas de ${node.label}`}
                    onClick={() => onDrill(node.subgraph_id!)}
                  >
                    ›
                  </button>
                )}
              </header>
              {isOpen &&
                sections.map(({ row, cards }) => (
                  <div key={row.id} className="fk-stage-lane" data-row={row.kind}>
                    <h4 className="fk-stage-lane-title">
                      <RowMark kind={row.kind} />
                      <span data-content={row.kind === 'lane' ? '' : undefined}>{row.label}</span>
                      <span className="st-num">{cards.length}</span>
                    </h4>
                    <CardStack
                      cards={cards}
                      highlight={highlight}
                      selectedEpisodeId={selectedEpisodeId}
                      onOpen={onOpenEpisode}
                      label={`${row.label}, ${node.label}`}
                    />
                  </div>
                ))}
            </section>
          </Fragment>
        );
      })}
    </div>
  );
}

/** Cascata: etapas de cima para baixo, uma conta por conversa em cada raia. */
function Cascade({ graph, model, highlight, selectedEpisodeId, onOpenEpisode, onDrill }: BoardProps) {
  return (
    <div className="fk-scroll" role="region" aria-label="Cascata de conversas por etapa" tabIndex={0}>
      <table className="fk-cascade">
        <thead>
          <tr>
            <th scope="col">Etapa</th>
            {model.rows.map((row) => (
              <th key={row.id} scope="col" data-row={row.kind}>
                <span data-content={row.kind === 'lane' ? '' : undefined}>{row.label}</span>
                <span className="fk-count">{row.total}</span>
              </th>
            ))}
          </tr>
        </thead>
        <tbody>
          {graph.nodes.map((node) => (
            <tr key={node.id} data-boundary={node.boundary_before ? '' : undefined}>
              <th scope="row">
                {node.boundary_before && (
                  <span className="fk-boundary" data-content="">
                    {node.boundary_before.label}
                  </span>
                )}
                <ColumnHead node={node} total={model.columnTotals.get(node.id) ?? 0} onDrill={onDrill} />
              </th>
              {model.rows.map((row) => {
                const cards = model.cells.get(cellKey(row.id, node.id)) ?? [];
                return (
                  <td key={row.id} data-row={row.kind}>
                    <div className="fk-beads">
                      {cards.map((card) => (
                        <button
                          key={card.epId}
                          type="button"
                          className="fk-bead"
                          data-galton-card=""
                          data-state={card.state}
                          data-failed={card.failed ? '' : undefined}
                          data-lit={highlight ? (highlight.has(card.epId) ? 'on' : 'off') : undefined}
                          aria-current={selectedEpisodeId === card.epId ? 'true' : undefined}
                          aria-label={`${card.who}${card.chip ? ` · ${card.chip}` : ''}`}
                          title={card.who}
                          onClick={() => onOpenEpisode(card.epId)}
                        >
                          {card.failed ? '✕' : ''}
                        </button>
                      ))}
                    </div>
                  </td>
                );
              })}
            </tr>
          ))}
        </tbody>
      </table>
    </div>
  );
}

export function GaltonBoard(props: BoardProps) {
  if (props.view === 'cascade') return <Cascade {...props} />;
  return props.compact ? <StageStack {...props} /> : <Matrix {...props} />;
}

/* ────────────────────────────────────────────────────────────────────────── */

interface JarDockProps {
  model: BoardModel;
  activeBinId: string | null;
  onToggleBin: (binId: string) => void;
}

/** Potes de desfecho, ancorados no rodapé do SimWorld. */
export function OutcomeJars({ model, activeBinId, onToggleBin }: JarDockProps) {
  return (
    <section className="jar-dock" aria-label="Desfechos das conversas">
      <div className="jar-row" style={{ gridTemplateColumns: `repeat(${model.jars.length}, minmax(0, 1fr))` }}>
        {model.jars.map((jar) => {
          const pct = Math.round(jar.share * 100);
          const fill = jar.n > 0 ? Math.max(0.06, Math.min(1, jar.share)) : 0;
          const notch = jar.prev ? Math.max(0, Math.min(1, jar.prev.share)) : null;
          const on = activeBinId === jar.bin.id;
          return (
            <button
              key={jar.bin.id}
              type="button"
              className="jar"
              data-kind={jar.bin.kind}
              data-outcome-jar=""
              aria-pressed={on}
              disabled={jar.n === 0}
              onClick={() => onToggleBin(jar.bin.id)}
            >
              <span
                className="jar-vessel"
                aria-hidden="true"
                data-notch={notch !== null ? '' : undefined}
                style={{ '--share': fill, '--at': notch ?? 0 } as CSSProperties}
              >
                <i className="jar-fill" />
                {notch !== null && (
                  <i className="jar-notch">
                    <em>{jar.prev!.version}</em>
                  </i>
                )}
              </span>
              <span className="jar-body">
                <span className="jar-figure">
                  <b>{jar.n}</b>
                  {model.showPct && <span className="jar-pct">{pct}%</span>}
                </span>
                <span className="jar-label" data-content="">
                  {jar.bin.label}
                </span>
                {jar.valueLabel && (
                  <span className="jar-value" data-content="">
                    {jar.valueLabel}
                  </span>
                )}
              </span>
            </button>
          );
        })}
      </div>
    </section>
  );
}
