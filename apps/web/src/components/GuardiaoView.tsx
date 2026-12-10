import {
  useCallback,
  useEffect,
  useLayoutEffect,
  useMemo,
  useRef,
  useState,
  type ClipboardEvent,
  type DragEvent,
  type KeyboardEvent,
  type ReactNode,
} from 'react';
import { createPortal } from 'react-dom';
import {
  applyGuardProposal,
  fetchGuardTable,
  sendGuardChat,
  type GuardActionLabel,
  type GuardChatFilter,
  type GuardProposal,
  type GuardStatusLabel,
  type GuardTableRow,
  type GuardTestVerdict,
} from '../lib/ontologyApi';

const ACTIONS: GuardActionLabel[] = ['Manter', 'Ocultar', 'Bloquear', 'Chamar humano', 'Avisar'];
const STATUSES: GuardStatusLabel[] = ['Fixa', 'Ativa', 'Em teste', 'Proposta', 'Desligada'];

const ACTION_TONE: Record<GuardActionLabel, string> = {
  Manter: 'keep',
  Ocultar: 'hide',
  Bloquear: 'block',
  'Chamar humano': 'human',
  Avisar: 'warn',
};

const STATUS_TONE: Record<GuardStatusLabel, string> = {
  Fixa: 'locked',
  Ativa: 'on',
  'Em teste': 'trial',
  Proposta: 'proposed',
  Desligada: 'off',
};

const VERDICT: Record<GuardTestVerdict['verdict'], { label: string; tone: string }> = {
  pass: { label: 'Passa', tone: 'keep' },
  mask: { label: 'Sai com o dado oculto', tone: 'hide' },
  block: { label: 'É bloqueada', tone: 'block' },
  escalate: { label: 'Vai para um humano', tone: 'human' },
};

/** Sugestões do estado vazio: o rótulo é o que se lê, `send` é o que o Alex recebe. */
const STARTERS: Array<{ label: string; send: string }> = [
  { label: 'Ocultar e-mail pessoal', send: 'Ocultar e-mail pessoal' },
  { label: 'Testar frase com CPF', send: 'Testa essa frase: meu CPF é 123.456.789-09' },
  { label: 'Listar só as regras que bloqueiam', send: 'Listar só as regras que bloqueiam' },
];

const PAGE = 60;
const MAX_ATTACHMENT_CHARS = 900_000;
const NARROW_QUERY = '(max-width: 1020px)';

type ProposalState = 'pending' | 'applying' | 'done' | 'cancelled' | 'stale' | 'error';

interface ChatMsg {
  id: string;
  role: 'user' | 'alex';
  text: string;
  tone?: 'pii' | 'error';
  attachmentName?: string;
  proposal?: GuardProposal;
  proposalState?: ProposalState;
  proposalError?: string;
  test?: GuardTestVerdict;
  /** Fora do histórico enviado ao Alex: recusas, erros e arquivos sem texto. */
  inHistory: boolean;
}

interface Overview {
  total: number;
  locked: number;
  trial: number;
}

let msgSeq = 0;
const nextId = () => `gd-${Date.now().toString(36)}-${(msgSeq += 1)}`;

function useNarrow(): boolean {
  const [narrow, setNarrow] = useState(() => window.matchMedia(NARROW_QUERY).matches);
  useEffect(() => {
    const mq = window.matchMedia(NARROW_QUERY);
    const onChange = () => setNarrow(mq.matches);
    mq.addEventListener('change', onChange);
    return () => mq.removeEventListener('change', onChange);
  }, []);
  return narrow;
}

type DiffPart = { text: string; kind: 'same' | 'add' | 'del' };

/** Diferença palavra a palavra (LCS) entre o texto anterior e o novo de uma regra. */
function diffWords(before: string, after: string): DiffPart[] {
  const a = before.split(/(\s+)/).filter(Boolean);
  const b = after.split(/(\s+)/).filter(Boolean);
  if (a.length * b.length > 160_000) {
    return [
      { text: before, kind: 'del' },
      { text: after, kind: 'add' },
    ];
  }
  const rows = a.length + 1;
  const cols = b.length + 1;
  const dp = new Uint16Array(rows * cols);
  for (let i = a.length - 1; i >= 0; i -= 1) {
    for (let j = b.length - 1; j >= 0; j -= 1) {
      dp[i * cols + j] =
        a[i] === b[j]
          ? dp[(i + 1) * cols + j + 1] + 1
          : Math.max(dp[(i + 1) * cols + j], dp[i * cols + j + 1]);
    }
  }
  const out: DiffPart[] = [];
  const push = (text: string, kind: DiffPart['kind']) => {
    const last = out[out.length - 1];
    if (last && last.kind === kind) last.text += text;
    else out.push({ text, kind });
  };
  let i = 0;
  let j = 0;
  while (i < a.length && j < b.length) {
    if (a[i] === b[j]) {
      push(a[i], 'same');
      i += 1;
      j += 1;
    } else if (dp[(i + 1) * cols + j] >= dp[i * cols + j + 1]) {
      push(a[i], 'del');
      i += 1;
    } else {
      push(b[j], 'add');
      j += 1;
    }
  }
  while (i < a.length) push(a[i++], 'del');
  while (j < b.length) push(b[j++], 'add');
  return out;
}

function looksLikeList(text: string): boolean {
  return text.split(/\r?\n/).filter((l) => l.trim()).length >= 3;
}

/* ── Ícones (traço fino, herdam a cor do texto) ── */
const Ico = ({ children }: { children: ReactNode }) => (
  <svg className="gd-ico" viewBox="0 0 16 16" fill="none" stroke="currentColor" strokeWidth="1.4" strokeLinecap="round" strokeLinejoin="round" aria-hidden="true">
    {children}
  </svg>
);
const SearchIco = () => <Ico><circle cx="7" cy="7" r="4.2" /><path d="m10.2 10.2 3.3 3.3" /></Ico>;
const LockIco = () => <Ico><rect x="3.5" y="7.2" width="9" height="6.2" rx="1.6" /><path d="M5.6 7.2V5.4a2.4 2.4 0 0 1 4.8 0v1.8" /></Ico>;
const UploadIco = () => <Ico><path d="M8 10.5V2.8M5.2 5.4 8 2.6l2.8 2.8M3 10.8v1.4a1.3 1.3 0 0 0 1.3 1.3h7.4a1.3 1.3 0 0 0 1.3-1.3v-1.4" /></Ico>;
const SendIco = () => <Ico><path d="M8 13V3.2M4.2 6.8 8 3l3.8 3.8" /></Ico>;
const CloseIco = () => <Ico><path d="m4 4 8 8M12 4l-8 8" /></Ico>;
const ArrowIco = () => <Ico><path d="M3.5 8h9M9 4.5 12.5 8 9 11.5" /></Ico>;
const FileIco = () => <Ico><path d="M9.2 2.5H5a1.2 1.2 0 0 0-1.2 1.2v8.6A1.2 1.2 0 0 0 5 13.5h6a1.2 1.2 0 0 0 1.2-1.2V5.5l-3-3Z" /><path d="M9.2 2.5v3h3" /></Ico>;
const CheckIco = () => <Ico><path d="m3.5 8.4 3 3 6-6.6" /></Ico>;

function ActionBadge({ action }: { action: GuardActionLabel }) {
  return (
    <span className="gd-action" data-tone={ACTION_TONE[action] ?? 'keep'}>
      <i aria-hidden="true" />
      {action}
    </span>
  );
}

function StatusMark({ status }: { status: GuardStatusLabel }) {
  return (
    <span className="gd-status" data-tone={STATUS_TONE[status] ?? 'on'}>
      {status === 'Fixa' ? <LockIco /> : <i aria-hidden="true" />}
      {status}
    </span>
  );
}

function AlexMark() {
  return (
    <span className="gd-mark" aria-hidden="true">
      <i />
    </span>
  );
}

/* ── Cartão de proposta: antes/depois, lote e decisão ── */
function ProposalCard({
  msg,
  before,
  onConfirm,
  onCancel,
}: {
  msg: ChatMsg;
  /** A regra como está hoje na tabela, quando a proposta altera uma existente. */
  before?: GuardTableRow;
  onConfirm: (id: string) => void;
  onCancel: (id: string) => void;
}) {
  const [showAll, setShowAll] = useState(false);
  const p = msg.proposal;
  if (!p) return null;
  const state = msg.proposalState ?? 'pending';
  const batchRows = p.batch?.rows ?? [];
  const kindLabel =
    p.kind === 'create'
      ? 'Nova regra'
      : p.kind === 'disable'
        ? 'Desligar regra'
        : p.kind === 'batch'
          ? 'Lista de regras'
          : 'Alterar regra';
  const confirmLabel =
    p.kind === 'disable'
      ? 'Desligar'
      : p.kind === 'batch'
        ? `Aplicar ${p.batch?.new_count ?? batchRows.length}`
        : 'Confirmar';
  const diff = p.previous_rule && p.previous_rule !== p.rule ? diffWords(p.previous_rule, p.rule) : null;
  const shown = showAll ? batchRows : batchRows.slice(0, 5);

  return (
    <article className="gd-prop st-card is-raised" data-kind={p.kind} data-state={state} data-proposal="">
      <header className="gd-prop-head">
        <span className="gd-prop-kind">{kindLabel}</span>
        {p.kind !== 'batch' && (
          <span className="gd-prop-actions">
            {before && before.action !== p.action && p.kind !== 'disable' && (
              <>
                <ActionBadge action={before.action} />
                <ArrowIco />
              </>
            )}
            <ActionBadge action={p.action} />
          </span>
        )}
      </header>
      <h3 className="gd-prop-name" data-content="">{p.name}</h3>

      {p.kind === 'batch' ? (
        <>
          <p className="gd-prop-count">
            <b className="st-num">{p.batch?.new_count ?? batchRows.length}</b> novas
            {p.batch && p.batch.existing_count > 0 && (
              <>
                {' · '}
                <b className="st-num">{p.batch.existing_count}</b> já existem
              </>
            )}
          </p>
          <ul className="gd-prop-list">
            {shown.map((r, i) => (
              <li key={`${r.term}-${i}`}>
                <span data-content="">{r.name}</span>
                <ActionBadge action={r.action} />
              </li>
            ))}
          </ul>
          {batchRows.length > 5 && (
            <button type="button" className="gd-prop-more" onClick={() => setShowAll((v) => !v)}>
              {showAll ? 'Mostrar menos' : `+${batchRows.length - 5} regras`}
            </button>
          )}
        </>
      ) : diff ? (
        <dl className="gd-diff">
          <div>
            <dt>Antes</dt>
            <dd data-content="">
              {diff.filter((d) => d.kind !== 'add').map((d, i) => (d.kind === 'del' ? <del key={i}>{d.text}</del> : <span key={i}>{d.text}</span>))}
            </dd>
          </div>
          <div>
            <dt>Depois</dt>
            <dd data-content="">
              {diff.filter((d) => d.kind !== 'del').map((d, i) => (d.kind === 'add' ? <ins key={i}>{d.text}</ins> : <span key={i}>{d.text}</span>))}
            </dd>
          </div>
        </dl>
      ) : (
        <p className={p.kind === 'disable' ? 'gd-prop-rule is-off' : 'gd-prop-rule'} data-content="">{p.rule}</p>
      )}

      {p.impact_text && <p className="gd-prop-impact" data-content="">{p.impact_text}</p>}

      {(state === 'pending' || state === 'applying') && (
        <footer className="gd-prop-foot">
          <button type="button" className="st-btn is-primary" disabled={state === 'applying'} onClick={() => onConfirm(msg.id)}>
            {state === 'applying' ? 'Aplicando…' : confirmLabel}
          </button>
          <button type="button" className="st-btn is-ghost" disabled={state === 'applying'} onClick={() => onCancel(msg.id)}>
            Cancelar
          </button>
        </footer>
      )}
      {state === 'done' && (
        <p className="gd-prop-state is-done" role="status">
          <CheckIco /> Aplicada
        </p>
      )}
      {state === 'cancelled' && <p className="gd-prop-state" role="status">Cancelada. Nada mudou.</p>}
      {state === 'stale' && (
        <p className="gd-prop-state is-stale" role="status">A regra mudou enquanto isso. Peça de novo.</p>
      )}
      {state === 'error' && (
        <p className="gd-prop-state is-stale" role="status" data-content="">
          {msg.proposalError || 'Não foi possível aplicar agora.'}
        </p>
      )}
    </article>
  );
}

function TestCard({ test }: { test: GuardTestVerdict }) {
  const v = VERDICT[test.verdict] ?? VERDICT.pass;
  return (
    <div className="gd-test" data-test="">
      <code className="gd-test-phrase" data-content="">{test.masked_phrase}</code>
      <p className="gd-test-verdict">
        <span className="gd-action" data-tone={v.tone}>
          <i aria-hidden="true" />
          {v.label}
        </span>
        {test.matched_rule_name && <span className="gd-test-rule" data-content="">{test.matched_rule_name}</span>}
      </p>
    </div>
  );
}

export function GuardiaoView() {
  const narrow = useNarrow();

  /* Tabela */
  const [rows, setRows] = useState<GuardTableRow[]>([]);
  const [filteredCount, setFilteredCount] = useState(0);
  const [overview, setOverview] = useState<Overview | null>(null);
  const [agentName, setAgentName] = useState<string | null>(null);
  const [loaded, setLoaded] = useState(false);
  const [loadError, setLoadError] = useState<string | null>(null);
  const [action, setAction] = useState<GuardActionLabel | ''>('');
  const [status, setStatus] = useState<GuardStatusLabel | ''>('');
  const [query, setQuery] = useState('');
  const [debouncedQuery, setDebouncedQuery] = useState('');
  const [reloadTick, setReloadTick] = useState(0);
  const [visible, setVisible] = useState(PAGE);
  const [selectedId, setSelectedId] = useState<string | null>(null);
  const [flashIds, setFlashIds] = useState<string[]>([]);
  const [dragging, setDragging] = useState(false);

  /* Conversa */
  const [messages, setMessages] = useState<ChatMsg[]>([]);
  const [draft, setDraft] = useState('');
  const [sending, setSending] = useState(false);
  const [sheetOpen, setSheetOpen] = useState(false);

  const revisionRef = useRef('');
  const knownRowsRef = useRef(new Map<string, GuardTableRow>());
  const requestRef = useRef(0);
  const seededRef = useRef(false);
  const messagesRef = useRef<ChatMsg[]>([]);
  const mainRef = useRef<HTMLDivElement>(null);
  const sentinelRef = useRef<HTMLDivElement>(null);
  const threadRef = useRef<HTMLDivElement>(null);
  const inputRef = useRef<HTMLTextAreaElement>(null);
  const fileRef = useRef<HTMLInputElement>(null);
  const dragDepth = useRef(0);

  messagesRef.current = messages;

  useEffect(() => {
    const t = window.setTimeout(() => setDebouncedQuery(query.trim()), 180);
    return () => window.clearTimeout(t);
  }, [query]);

  useEffect(() => {
    const ticket = (requestRef.current += 1);
    const unfiltered = !action && !status && !debouncedQuery;
    fetchGuardTable({ action, status, q: debouncedQuery })
      .then((res) => {
        if (ticket !== requestRef.current) return;
        revisionRef.current = res.revision_sha256;
        for (const r of res.rows) knownRowsRef.current.set(r.id, r);
        setRows(res.rows);
        setFilteredCount(res.filtered_count);
        setAgentName(res.agent_display_name);
        setLoadError(null);
        setLoaded(true);
        if (unfiltered) {
          setOverview({
            total: res.total_count,
            locked: res.rows.filter((r) => r.status === 'Fixa').length,
            trial: res.rows.filter((r) => r.status === 'Em teste').length,
          });
        } else {
          setOverview((prev) => (prev ? { ...prev, total: res.total_count } : prev));
        }
        if (!seededRef.current) {
          seededRef.current = true;
          if (res.pending_proposals.length > 0) {
            setMessages((prev) => [
              ...prev,
              ...res.pending_proposals.map<ChatMsg>((proposal) => ({
                id: nextId(),
                role: 'alex',
                text: 'Esta proposta espera a sua decisão.',
                proposal,
                proposalState: 'pending',
                inHistory: false,
              })),
            ]);
          }
        }
      })
      .catch((err: unknown) => {
        if (ticket !== requestRef.current) return;
        setLoadError(err instanceof Error ? err.message : 'Não foi possível ler as regras.');
        setLoaded(true);
      });
  }, [action, status, debouncedQuery, reloadTick]);

  useEffect(() => {
    setVisible(PAGE);
  }, [action, status, debouncedQuery]);

  /* Revela mais linhas quando o fim da tabela se aproxima (sem linhas-fantasma no tbody). */
  useEffect(() => {
    const el = sentinelRef.current;
    if (!el || visible >= rows.length) return;
    const io = new IntersectionObserver(
      (entries) => {
        if (entries.some((e) => e.isIntersecting)) setVisible((v) => Math.min(rows.length, v + PAGE));
      },
      { root: narrow ? null : mainRef.current, rootMargin: '480px 0px' },
    );
    io.observe(el);
    return () => io.disconnect();
  }, [visible, rows.length, narrow]);

  useEffect(() => {
    if (flashIds.length === 0) return;
    const idx = rows.findIndex((r) => flashIds.includes(r.id));
    if (idx >= 0) {
      if (idx >= visible) setVisible(idx + 1);
      window.requestAnimationFrame(() => {
        document.querySelector(`[data-rule-id="${CSS.escape(rows[idx].id)}"]`)?.scrollIntoView({ block: 'center' });
      });
    }
    const t = window.setTimeout(() => setFlashIds([]), 2600);
    return () => window.clearTimeout(t);
    // eslint-disable-next-line react-hooks/exhaustive-deps
  }, [flashIds, rows]);

  useEffect(() => {
    const el = threadRef.current;
    if (el) el.scrollTop = el.scrollHeight;
  }, [messages, sending, sheetOpen]);

  useLayoutEffect(() => {
    const el = inputRef.current;
    if (!el) return;
    el.style.height = 'auto';
    el.style.height = `${Math.min(132, el.scrollHeight)}px`;
  }, [draft, sheetOpen, narrow]);

  useEffect(() => {
    if (!narrow || !sheetOpen) return;
    const onKey = (e: globalThis.KeyboardEvent) => {
      if (e.key === 'Escape') setSheetOpen(false);
    };
    document.addEventListener('keydown', onKey);
    return () => document.removeEventListener('keydown', onKey);
  }, [narrow, sheetOpen]);

  const focusComposer = useCallback(() => {
    window.requestAnimationFrame(() => {
      const el = inputRef.current;
      if (!el) return;
      el.focus();
      el.setSelectionRange(el.value.length, el.value.length);
    });
  }, []);

  const applyFilter = useCallback((filter: GuardChatFilter | null) => {
    setAction(filter?.action ?? '');
    setStatus(filter?.status ?? '');
    setQuery(filter?.query ?? '');
  }, []);

  const clearFilters = useCallback(() => applyFilter(null), [applyFilter]);

  const send = useCallback(
    async (opts: { text: string; attachment?: { filename: string; content: string } }) => {
      const text = opts.text.trim();
      const attachment = opts.attachment;
      if ((!text && !attachment) || sending) return;

      const history = messagesRef.current
        .filter((m) => m.inHistory && m.text.trim())
        .slice(-10)
        .map((m) => ({ role: m.role === 'user' ? ('user' as const) : ('assistant' as const), text: m.text }));

      const userId = nextId();
      setMessages((prev) => [
        ...prev,
        { id: userId, role: 'user', text, attachmentName: attachment?.filename, inHistory: Boolean(text) },
      ]);
      setDraft('');
      setSending(true);
      setSheetOpen(true);

      try {
        const res = await sendGuardChat({
          message: text,
          history,
          attachment,
          revision_sha256: revisionRef.current || undefined,
        });

        // 422: dado pessoal cru. A mensagem sai da conversa e volta ao campo para ser reescrita.
        if (res.status === 422) {
          setMessages((prev) => [
            ...prev.filter((m) => m.id !== userId),
            { id: nextId(), role: 'alex', text: res.data.reply, tone: 'pii', inHistory: false },
          ]);
          if (text && !attachment) setDraft(text);
          return;
        }

        if (res.status >= 400 || !res.data.ok) {
          setMessages((prev) => [
            ...prev,
            { id: nextId(), role: 'alex', text: res.data.reply, tone: 'error', inHistory: false },
          ]);
          return;
        }

        const test = res.data.test_result;
        setMessages((prev) => [
          // Em teste de frase, só a versão mascarada permanece na conversa e no histórico.
          ...prev.map((m) => (m.id === userId && test ? { ...m, text: `Testa essa frase: ${test.masked_phrase}` } : m)),
          {
            id: nextId(),
            role: 'alex',
            text: res.data.reply,
            proposal: res.data.proposal,
            proposalState: res.data.proposal ? 'pending' : undefined,
            test,
            inHistory: true,
          },
        ]);
        if (res.data.filter !== undefined) applyFilter(res.data.filter);
      } catch {
        setMessages((prev) => [
          ...prev,
          { id: nextId(), role: 'alex', text: 'Não consegui falar com o Alex agora. Tente de novo.', tone: 'error', inHistory: false },
        ]);
      } finally {
        setSending(false);
        focusComposer();
      }
    },
    [sending, applyFilter, focusComposer],
  );

  const sendFile = useCallback(
    async (file: File) => {
      let content = '';
      try {
        content = await file.text();
      } catch {
        content = '';
      }
      if (!content.trim()) {
        setSheetOpen(true);
        setMessages((prev) => [
          ...prev,
          { id: nextId(), role: 'alex', text: 'Esse arquivo está vazio ou não pôde ser lido.', tone: 'error', inHistory: false },
        ]);
        return;
      }
      void send({ text: '', attachment: { filename: file.name || 'lista.csv', content: content.slice(0, MAX_ATTACHMENT_CHARS) } });
    },
    [send],
  );

  const setProposalState = useCallback((id: string, state: ProposalState, error?: string) => {
    setMessages((prev) => prev.map((m) => (m.id === id ? { ...m, proposalState: state, proposalError: error } : m)));
  }, []);

  const confirmProposal = useCallback(
    async (id: string) => {
      const msg = messagesRef.current.find((m) => m.id === id);
      const p = msg?.proposal;
      if (!p || msg.proposalState !== 'pending') return;
      setProposalState(id, 'applying');
      try {
        const res = await applyGuardProposal({ proposal_id: p.proposal_id, proposal_sha256: p.proposal_sha256 });
        if (res.status === 409 || res.data.stale) {
          setProposalState(id, 'stale');
          setReloadTick((t) => t + 1);
          return;
        }
        if (res.data.applied) {
          setProposalState(id, 'done');
          const changed = res.data.rows ?? (res.data.row ? [res.data.row] : []);
          if (res.data.revision_sha256) revisionRef.current = res.data.revision_sha256;
          setFlashIds(changed.map((r) => r.id));
          setReloadTick((t) => t + 1);
          return;
        }
        setProposalState(id, 'error', res.data.error);
      } catch {
        setProposalState(id, 'error');
      }
    },
    [setProposalState],
  );

  const cancelProposal = useCallback((id: string) => setProposalState(id, 'cancelled'), [setProposalState]);

  const askAbout = useCallback(
    (row: GuardTableRow) => {
      setSelectedId(row.id);
      setDraft(`Sobre "${row.name}": `);
      setSheetOpen(true);
      focusComposer();
    },
    [focusComposer],
  );

  const onComposerKey = (e: KeyboardEvent<HTMLTextAreaElement>) => {
    if (e.key === 'Enter' && !e.shiftKey && !e.nativeEvent.isComposing) {
      e.preventDefault();
      void send({ text: draft });
    }
  };

  const onComposerPaste = (e: ClipboardEvent<HTMLTextAreaElement>) => {
    const file = e.clipboardData.files[0];
    if (file) {
      e.preventDefault();
      void sendFile(file);
    }
  };

  const onTablePaste = (e: ClipboardEvent<HTMLElement>) => {
    const target = e.target as HTMLElement;
    if (target.closest('input, textarea, select')) return;
    const file = e.clipboardData.files[0];
    if (file) {
      e.preventDefault();
      void sendFile(file);
      return;
    }
    const text = e.clipboardData.getData('text/plain');
    if (looksLikeList(text)) {
      e.preventDefault();
      void send({ text: '', attachment: { filename: 'lista-colada.csv', content: text.slice(0, MAX_ATTACHMENT_CHARS) } });
    }
  };

  const hasFiles = (e: DragEvent<HTMLElement>) => Array.from(e.dataTransfer.types).includes('Files');
  const onDragEnter = (e: DragEvent<HTMLElement>) => {
    if (!hasFiles(e)) return;
    e.preventDefault();
    dragDepth.current += 1;
    setDragging(true);
  };
  const onDragLeave = (e: DragEvent<HTMLElement>) => {
    if (!hasFiles(e)) return;
    dragDepth.current = Math.max(0, dragDepth.current - 1);
    if (dragDepth.current === 0) setDragging(false);
  };
  const onDrop = (e: DragEvent<HTMLElement>) => {
    if (!hasFiles(e)) return;
    e.preventDefault();
    dragDepth.current = 0;
    setDragging(false);
    const file = e.dataTransfer.files[0];
    if (file) void sendFile(file);
  };

  const shownRows = useMemo(() => rows.slice(0, visible), [rows, visible]);
  const filtered = Boolean(action || status || debouncedQuery);
  const remaining = rows.length - shownRows.length;

  const rail = (
    <aside
      className="gd-rail"
      data-open={sheetOpen ? '' : undefined}
      aria-label="Conversa com o Alex"
      role={narrow ? 'dialog' : undefined}
      aria-modal={narrow ? true : undefined}
    >
      <header className="gd-rail-head">
        <AlexMark />
        <div>
          <b>Alex</b>
          <span>Nada muda sem a sua confirmação</span>
        </div>
        <button type="button" className="gd-rail-close" aria-label="Fechar conversa" onClick={() => setSheetOpen(false)}>
          <CloseIco />
        </button>
      </header>

      <div className="gd-thread" ref={threadRef} role="log" aria-label="Mensagens" tabIndex={0}>
        {messages.length === 0 ? (
          <div className="gd-empty">
            <p className="gd-empty-title">O que você quer proteger?</p>
            <p className="gd-empty-sub">Peça em português. O Alex propõe, você confirma.</p>
            <ul className="gd-starters">
              {STARTERS.map((s) => (
                <li key={s.label}>
                  <button type="button" className="gd-starter" disabled={sending} onClick={() => void send({ text: s.send })}>
                    <span>{s.label}</span>
                    <ArrowIco />
                  </button>
                </li>
              ))}
            </ul>
          </div>
        ) : (
          messages.map((m) =>
            m.role === 'user' ? (
              <div key={m.id} className="gd-msg is-user">
                {m.attachmentName && (
                  <span className="gd-file">
                    <FileIco />
                    <span data-content="">{m.attachmentName}</span>
                  </span>
                )}
                {m.text && <p data-content="">{m.text}</p>}
              </div>
            ) : (
              <div key={m.id} className="gd-msg is-alex" data-tone={m.tone}>
                <AlexMark />
                <div className="gd-msg-body">
                  {m.tone === 'pii' ? (
                    <p className="gd-notice" role="status" data-pii-refusal="">
                      <LockIco />
                      <span data-content="">{m.text}</span>
                    </p>
                  ) : (
                    <p data-content="">{m.text}</p>
                  )}
                  {m.test && <TestCard test={m.test} />}
                  {m.proposal && (
                    <ProposalCard
                      msg={m}
                      before={m.proposal.target_rule_id ? knownRowsRef.current.get(m.proposal.target_rule_id) : undefined}
                      onConfirm={(id) => void confirmProposal(id)} onCancel={cancelProposal}
                    />
                  )}
                </div>
              </div>
            ),
          )
        )}
        {sending && (
          <div className="gd-msg is-alex is-thinking" role="status" aria-label="O Alex está respondendo">
            <AlexMark />
            <span className="gd-dots" aria-hidden="true"><i /><i /><i /></span>
          </div>
        )}
      </div>

      <form
        className="gd-composer"
        onSubmit={(e) => {
          e.preventDefault();
          void send({ text: draft });
        }}
      >
        <textarea
          ref={inputRef}
          rows={1}
          value={draft}
          placeholder="Peça ao Alex…"
          aria-label="Mensagem para o Alex"
          onChange={(e) => setDraft(e.target.value)}
          onKeyDown={onComposerKey}
          onPaste={onComposerPaste}
        />
        <button type="submit" className="gd-send" aria-label="Enviar" disabled={sending || !draft.trim()}>
          <SendIco />
        </button>
      </form>
    </aside>
  );

  return (
    <section className="gd-room" aria-label="Guardião">
      <div className="gd-main" ref={mainRef}>
        <div className="gd-wrap">
          <header className="st-head">
            <div>
              <p className="st-kicker">
                Guardião
                {agentName && (
                  <>
                    {' · '}
                    <span data-content="">{agentName}</span>
                  </>
                )}
              </p>
              <h1 className="st-title">Regras de proteção</h1>
            </div>
            {overview && (
              <p className="gd-overview">
                <span><b className="st-num">{overview.total}</b> regras</span>
                <span><b className="st-num">{overview.locked}</b> fixas</span>
                {overview.trial > 0 && <span><b className="st-num">{overview.trial}</b> em teste</span>}
              </p>
            )}
          </header>

          <div
            className="gd-sheet st-card"
            data-dragging={dragging ? '' : undefined}
            onDragEnter={onDragEnter}
            onDragOver={(e) => {
              if (hasFiles(e)) e.preventDefault();
            }}
            onDragLeave={onDragLeave}
            onDrop={onDrop}
            onPaste={onTablePaste}
          >
            <div className="gd-tools">
              <label className="gd-search">
                <SearchIco />
                <span className="gd-sr">Buscar regra</span>
                <input
                  type="search"
                  value={query}
                  placeholder="Buscar regra"
                  onChange={(e) => setQuery(e.target.value)}
                />
              </label>
              <label className="gd-select">
                <span className="gd-sr">Status</span>
                <select value={status} onChange={(e) => setStatus(e.target.value as GuardStatusLabel | '')}>
                  <option value="">Todos os status</option>
                  {STATUSES.map((s) => (
                    <option key={s} value={s}>{s}</option>
                  ))}
                </select>
              </label>
              <button type="button" className="st-btn is-ghost gd-import" onClick={() => fileRef.current?.click()}>
                <UploadIco />
                <span>Importar CSV</span>
              </button>
              <input
                ref={fileRef}
                type="file"
                accept=".csv,.txt,text/csv,text/plain"
                hidden
                onChange={(e) => {
                  const file = e.target.files?.[0];
                  e.target.value = '';
                  if (file) void sendFile(file);
                }}
              />
            </div>

            <div className="gd-filters">
              <div className="gd-chips" role="group" aria-label="Filtrar por ação">
                <button type="button" className="st-chip" aria-pressed={action === ''} onClick={() => setAction('')}>
                  Todas
                </button>
                {ACTIONS.map((a) => (
                  <button
                    key={a}
                    type="button"
                    className="st-chip gd-chip"
                    data-tone={ACTION_TONE[a]}
                    aria-pressed={action === a}
                    onClick={() => setAction(action === a ? '' : a)}
                  >
                    <i aria-hidden="true" />
                    {a}
                  </button>
                ))}
              </div>
              {loaded && filtered && (
                <p className="gd-count" role="status">
                  <span className="st-num">{filteredCount}</span> de <span className="st-num">{overview?.total ?? filteredCount}</span>
                </p>
              )}
            </div>

            {!loaded ? (
              <p className="st-state">Lendo as regras…</p>
            ) : loadError ? (
              <div className="st-state">
                <b>As regras não carregaram</b>
                <span data-content="">{loadError}</span>
                <button type="button" className="st-btn" onClick={() => setReloadTick((t) => t + 1)}>Tentar de novo</button>
              </div>
            ) : rows.length === 0 ? (
              <div className="st-state">
                <b>Nenhuma regra aqui</b>
                <span>Nada corresponde a esse filtro.</span>
                {filtered && (
                  <button type="button" className="st-btn" onClick={clearFilters}>Limpar filtros</button>
                )}
              </div>
            ) : (
              <table className="gd-table">
                <thead>
                  <tr>
                    <th scope="col">Nome</th>
                    <th scope="col">Regra</th>
                    <th scope="col">Ação</th>
                    <th scope="col">Status</th>
                  </tr>
                </thead>
                <tbody>
                  {shownRows.map((row) => (
                    <tr
                      key={row.id}
                      data-rule-id={row.id}
                      data-locked={row.readonly ? '' : undefined}
                      data-off={row.status === 'Desligada' ? '' : undefined}
                      data-selected={selectedId === row.id ? '' : undefined}
                      data-flash={flashIds.includes(row.id) ? '' : undefined}
                      onClick={() => askAbout(row)}
                    >
                      <td className="gd-c-name">
                        <button
                          type="button"
                          className="gd-name"
                          aria-label={`Perguntar ao Alex sobre ${row.name}`}
                          onClick={(e) => {
                            e.stopPropagation();
                            askAbout(row);
                          }}
                        >
                          <span data-content="">{row.name}</span>
                        </button>
                      </td>
                      <td className="gd-c-rule">
                        <span className="gd-rule" data-content="">{row.rule}</span>
                      </td>
                      <td className="gd-c-action">
                        <ActionBadge action={row.action} />
                      </td>
                      <td className="gd-c-status">
                        <StatusMark status={row.status} />
                      </td>
                    </tr>
                  ))}
                </tbody>
              </table>
            )}

            {loaded && !loadError && remaining > 0 && (
              <div className="gd-more" ref={sentinelRef}>
                <button type="button" className="st-btn is-ghost" onClick={() => setVisible((v) => Math.min(rows.length, v + PAGE))}>
                  Mostrar mais <span className="st-num">{Math.min(PAGE, remaining)}</span>
                </button>
              </div>
            )}

            {dragging && (
              <div className="gd-drop" aria-hidden="true">
                <UploadIco />
                <span>Solte a lista para o Alex revisar</span>
              </div>
            )}
          </div>
        </div>
      </div>

      {narrow ? (
        <>
          <button type="button" className="gd-bar" aria-expanded={sheetOpen} onClick={() => { setSheetOpen(true); focusComposer(); }}>
            <AlexMark />
            <span>Peça ao Alex…</span>
            <SendIco />
          </button>
          {sheetOpen && createPortal(<div className="gd-sheet-layer">{rail}</div>, document.body)}
        </>
      ) : (
        rail
      )}
    </section>
  );
}
