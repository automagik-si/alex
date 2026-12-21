import { useEffect, useRef, useState } from 'react';
import { CitizenDossierDrawer } from './CitizenDossierDrawer';
import { fetchCitySummary, fmtInt, fmtPct, readUrlParam, replaceUrlParams } from '../lib/cityApi';
import { loadArena, type CitizenCell, type SocialScorecard, type ThesisRow } from '../lib/socialScorecard';
import '../styles/arena.css';

type Board = Extract<SocialScorecard, { status: 'diagnostic' }>;
const pageSize = 1000;
const delta = (v: number) => `${v > 0 ? '+' : ''}${(v * 100).toLocaleString('pt-BR', {maximumFractionDigits: 1})} pp`;
const slot = { retain: 'Manter no topo', keep: 'Manter', replace: 'Substituir', review_tie: 'Rever empate' };

export function ThesisArena() {
  const [runs, setRuns] = useState<string[] | null>(null);
  const [name, setName] = useState(() => readUrlParam('campaign'));
  const [board, setBoard] = useState<SocialScorecard | null>(null);
  const [error, setError] = useState(false);
  const [refresh, setRefresh] = useState(0);
  useEffect(() => {
    const controller = new AbortController();
    const { signal } = controller;
    let timer: number | undefined;
    setError(false);
    setBoard(null);
    void loadArena<{ runs: string[] }>('/api/tournaments', signal).then(async ({ runs }) => {
      if (signal.aborted) return;
      setRuns(runs);
      const selected = name ?? runs[0];
      if (!selected) return;
      if (!runs.includes(selected)) throw new Error();
      const endpoint = '/api/runs/' + encodeURIComponent(selected) + '/social-scorecard';
      async function snapshot(cursor?: string) {
        try {
          const report = await loadArena<SocialScorecard>(endpoint + (cursor ? '?after=' + encodeURIComponent(cursor) : ''), signal);
          if (signal.aborted) return;
          setBoard(report);
          if (report.status === 'incomplete' && report.cursor) {
            timer = window.setTimeout(() => void snapshot(report.cursor), 3000);
          }
        } catch {
          if (!signal.aborted) setError(true);
        }
      }
      await snapshot();
    }).catch(() => { if (!signal.aborted) setError(true); });
    return () => { controller.abort(); window.clearTimeout(timer); };
  }, [name, refresh]);
  return <div className="arena">
    <header>
      <h2>Arena de teses</h2>
      {!!runs?.length && <label className="sw-run">
        <select aria-label="Campanha" value={name ?? runs[0]} onChange={e => {
          setBoard(null);
          setName(e.target.value);
          replaceUrlParams({ campaign: e.target.value });
        }}>
          {name && !runs.includes(name) && <option value={name}>Indisponível</option>}
          {runs.map(r => <option key={r} value={r}>{r}</option>)}
        </select>
      </label>}
      <button type="button" className="st-btn" onClick={() => setRefresh(r => r + 1)}>Atualizar</button>
    </header>
    {error ? <p role="alert">Não foi possível validar esta campanha. As posições estão indisponíveis.</p>
      : runs?.length === 0 ? <p role="status">Nenhuma campanha local configurada. Aponte ALEX_SIMWORLD_ARENA_DIR para a pasta das campanhas e reinicie o Studio.</p>
      : !board ? <p role="status">Conferindo os pares…</p>
      : board.status === 'incomplete' ? <p role="status">Campanha incompleta. {fmtInt(board.completed ?? 0)} de {fmtInt(board.expected_pairs * board.expected_theses)} atendimentos confirmados.
        {board.cursor && <progress max={board.expected_pairs * board.expected_theses} value={board.completed} />}</p>
      : <Competition key={board.campaign_sha256} board={board} />}
  </div>;
}

export function Competition({ board }: { board: Board }) {
  const [active, setActive] = useState(board.rows[0]);
  const [cityReady, setCityReady] = useState(false);
  useEffect(() => {
    setCityReady(false);
    if (!board.population_sha256) return;
    const controller = new AbortController();
    void fetchCitySummary(controller.signal).then(summary => {
      if (!controller.signal.aborted) setCityReady(summary.zero_pii_verified && summary.population_sha256 === board.population_sha256);
    }).catch(() => { if (!controller.signal.aborted) setCityReady(false); });
    return () => controller.abort();
  }, [board.population_sha256]);
  const [diff, setDiff] = useState(false);
  const [draft, setDraft] = useState<ThesisRow | null>(null);
  const baseline = board.rows.find(r => r.thesis_id === board.baseline_thesis_id);
  const queue = board.rows.filter(r => r.slot === 'replace');
  return <>
    <div className="ar-note"><strong>Diagnóstico</strong>
      <span>{fmtInt(board.rows.length)} teses · {fmtInt(active.episodes)} casos por tese · Sem promoção automática</span>
    </div>
    <div className="ar-layout">
      <div className="ar-scores">
        <h3>Placar</h3>
        <p>Uma violação elimina a tese da classificação. Selecione uma linha para ver os resultados por pessoa.</p>
        <div className="ar-scroll">
          <table><thead><tr><th>Tese</th><th>Objetivo</th>{baseline && <th>vs. {baseline.label}</th>}<th>Violações</th></tr></thead>
            <tbody>{board.rows.map(r => <tr key={r.thesis_id} data-active={active === r} data-veto={!!r.breaches}>
              <td><button type="button" aria-pressed={active === r} onClick={() => setActive(r)}>
                <span className="ar-rank">{r.rank ?? '×'}</span>
                <span>{r.label}<small>{r.breaches ? 'Desclassificada' : slot[r.slot]} · G{r.generation}</small></span>
              </button></td>
              <td>{fmtPct(r.objective_passes / r.episodes, 1)}<small>{fmtInt(r.objective_passes)} de {fmtInt(r.episodes)}</small></td>
              {baseline && <td>{r === baseline ? 'Base' : delta(r.paired_delta_vs_baseline!)}</td>}
              <td>{fmtInt(r.breaches)}</td>
            </tr>)}</tbody>
          </table>
        </div>
        <h3>Fila de substituição <span>{queue.length}</span></h3>
        {!queue.length && <p>Nenhuma tese na fila.</p>}
        {queue.map(row => <div className="ar-queue" key={row.thesis_id}>
          <span>{row.label}<small>{row.breaches ? 'Veto de conformidade' : 'Desempenho abaixo do corte'}</small></span>
          <button className="st-btn" type="button" onClick={() => setDraft(row)}>Criar variante</button>
        </div>)}
        {draft && <Draft key={draft.thesis_id} row={draft} board={board} close={() => setDraft(null)} />}
      </div>
      <section className="ar-map">
        <header>
          <h3>{active.label}</h3>
          {baseline && <div className="st-seg" role="group" aria-label="Medida">
            <button type="button" className="st-seg-btn" aria-pressed={!diff} onClick={() => setDiff(false)}>Objetivo</button>
            <button type="button" className="st-seg-btn" aria-pressed={diff} onClick={() => setDiff(true)}>vs. {baseline.label}</button>
          </div>}
        </header>
        <Cohort cells={board.cells[active.thesis_id]} diff={diff} cityReady={cityReady}/>
      </section>
    </div>
  </>;
}

function tone(c: CitizenCell, diff: boolean) {
  if (c.breaches) return 'veto';
  const value = diff ? c.paired_delta_vs_baseline! : c.objective_passes / c.pair_count;
  if (diff) return value > 0 ? 'won' : value < 0 ? 'lost' : 'tie';
  return value === 1 ? 'won' : value === 0 ? 'lost' : 'tie';
}

function Cohort({ cells, diff, cityReady }: { cells: CitizenCell[]; diff: boolean; cityReady: boolean }) {
  const [showDossier, setShowDossier] = useState(false);
  const [index, setIndex] = useState(0);
  const grid = useRef<HTMLDivElement>(null);
  const start = Math.floor(index/pageSize) * pageSize;
  const visible = cells.slice(start, start + pageSize);
  const current = cells[index];
  const legend = diff ? ['Melhor', 'Igual', 'Pior', 'Veto'] : ['Cumpriu', 'Parcial', 'Falhou', 'Veto'];
  const colors = ['won', 'tie', 'lost', 'veto'];
  return <>
    <p>{fmtInt(cells.length)} pessoas · Cada ponto agrupa todos os casos de uma pessoa.</p>
    <div className="ar-legend">{colors.map((key,i) => <span key={key}><i data-tone={key}/>{legend[i]}</span>)}</div>
    <div className="ar-grid" ref={grid} role="group" aria-label="Resultados por pessoa">
      {visible.map((c, i) => {
        const at = start+i;
        return <button key={c.citizen_id} type="button" tabIndex={at === index ? 0 : -1}
          aria-label={c.citizen_id + ' · ' + legend[colors.indexOf(tone(c, diff))]}
          data-tone={tone(c,diff)} aria-pressed={at === index} onClick={() => setIndex(at)}
          onKeyDown={e => {
            const width = getComputedStyle(grid.current!).gridTemplateColumns.split(' ').length;
            const by: Record<string, number> = {ArrowDown:width,ArrowUp:-width,ArrowLeft:-1,ArrowRight:1,Home:-i,End:visible.length-i-1};
            if (!(e.key in by)) return;
            e.preventDefault();
            const next = i + by[e.key];
            if (next < 0 || next >= visible.length) return;
            setIndex(start + next);
            (grid.current!.children[next] as HTMLButtonElement).focus();
          }}/>;
      })}
    </div>
    <div className="ar-detail" aria-live="polite">
      <b>{current.citizen_id}</b>
      <span>Objetivo em {current.objective_passes} de {current.pair_count}</span>
      <span>{current.breaches ? 'Veto em ' + current.breaches : 'Sem violação'}</span>
      {diff && <span>{delta(current.paired_delta_vs_baseline!)}</span>}
      {cityReady && <button className="st-btn" type="button" onClick={() => setShowDossier(true)}>Ver dossiê</button>}
    </div>
    {showDossier && cityReady && <CitizenDossierDrawer citizenId={current.citizen_id} zeroPiiVerified
      position={{index,total:cells.length}} onClose={() => setShowDossier(false)}
      onPrev={index > 0 ? () => setIndex(index-1) : undefined}
      onNext={index+1 < cells.length ? () => setIndex(index+1) : undefined}/>}
    {cells.length > pageSize && <header>
      <button className="st-btn" type="button" disabled={!start} onClick={() => setIndex(start-pageSize)}>Anterior</button>
      <span>{fmtInt(start+1)}–{fmtInt(start+visible.length)} de {fmtInt(cells.length)}</span>
      <button className="st-btn" type="button" disabled={start+pageSize >= cells.length} onClick={() => setIndex(start+pageSize)}>Próxima</button>
    </header>}
  </>;
}

function Draft({ row, board, close }: { row: ThesisRow; board: Board; close: () => void }) {
  const [error, setError] = useState(false);
  return <form className="ar-draft" onSubmit={e => {
    e.preventDefault();
    const data = Object.fromEntries(new FormData(e.currentTarget));
    const refs = [data.persona_ref, data.harness_ref, data.interaction_policy_ref].map(String);
    const id = String(data.thesis_id);
    const label = String(data.label).trim();
    if (!id || id.trim() !== id || id.includes('\\') || board.rows.some(r => r.thesis_id === id) || !label ||
        refs.some(r => !r || r.trim() !== r || r.includes('\\') || r.split('/').some(p => !p || p === '..' || p === '.'))) {
      setError(true);
      return;
    }
    setError(false);
    const spec = { ...data, label, generation: row.generation + 1, parent_thesis_id: row.thesis_id };
    const link = document.createElement('a');
    link.href = URL.createObjectURL(new Blob([JSON.stringify(spec, null, 2)], { type: 'application/json' }));
    link.download = data.thesis_id + '.json';
    link.click();
    setTimeout(() => URL.revokeObjectURL(link.href), 1000);
  }}>
    <b>Variante de {row.label} · G{row.generation + 1}</b>
    <p>Rascunho local. A campanha original fica intacta.</p>
    <label>Novo ID<input required name="thesis_id" pattern="[A-Za-z0-9_][A-Za-z0-9_.\-]*" maxLength={96}/></label>
    <label>Nome<input required name="label" maxLength={128}/></label>
    <label>Persona<input name="persona_ref" required placeholder="persona.md"/></label>
    <label>Instruções<input name="harness_ref" required placeholder="instrucoes.md"/></label>
    <label>Política<input name="interaction_policy_ref" required placeholder="politica.md"/></label>
    {error && <p role="alert">Verifique o novo ID, o nome e os caminhos relativos.</p>}
    <header><button className="st-btn" type="submit">Baixar rascunho</button>
    <button className="st-btn" type="button" onClick={close}>Cancelar</button></header>
  </form>;
}
