import {
  Children,
  cloneElement,
  createContext,
  isValidElement,
  memo,
  useCallback,
  useContext,
  useEffect,
  useMemo,
  useRef,
  useState,
  type ReactElement,
  type ReactNode,
} from 'react';
import {
  StreamdownContext,
  extractTableDataFromElement,
  tableDataToMarkdown,
  useIsCodeFenceIncomplete,
  type Components,
  type ExtraProps,
} from 'streamdown';
import {
  InfoCardView,
  MetricGridCardView,
  SectionDividerView,
  StatusBadgeView,
  detectStatusTone,
  type CalloutTone,
} from './GenerativeCards';
import { parseCardFenceBlock, parseMetricsFenceBlock } from '../jsonRender/stream';

// ---------------------------------------------------------------------------
// Icons (lightweight inline SVGs matching Alexandria's 1.5px stroke language)
// ---------------------------------------------------------------------------
const CopyIcon = () => (
  <svg viewBox="0 0 16 16" width="14" height="14" fill="none" stroke="currentColor" strokeWidth="1.45" strokeLinecap="round" strokeLinejoin="round" aria-hidden="true">
    <rect x="5.5" y="5.5" width="8" height="8" rx="1.6" />
    <path d="M10.5 5.5V3.9A1.4 1.4 0 0 0 9.1 2.5H3.9A1.4 1.4 0 0 0 2.5 3.9v5.2a1.4 1.4 0 0 0 1.4 1.4h1.6" />
  </svg>
);

const CheckIcon = () => (
  <svg viewBox="0 0 16 16" width="14" height="14" fill="none" stroke="currentColor" strokeWidth="1.75" strokeLinecap="round" strokeLinejoin="round" aria-hidden="true">
    <path d="M3.2 8.4l3.1 3.1 6.5-6.8" />
  </svg>
);

const TableIcon = () => (
  <svg viewBox="0 0 16 16" width="13" height="13" fill="none" stroke="currentColor" strokeWidth="1.35" strokeLinecap="round" strokeLinejoin="round" aria-hidden="true">
    <rect x="2" y="2.5" width="12" height="11" rx="1.8" />
    <path d="M2 6h12M6.5 6v7.5" />
  </svg>
);

const CalloutIcon = ({ tone }: { tone: Exclude<CalloutTone, 'neutral'> }) => {
  if (tone === 'tip') {
    return (
      <svg viewBox="0 0 16 16" width="14" height="14" fill="none" stroke="currentColor" strokeWidth="1.5" strokeLinecap="round" strokeLinejoin="round" aria-hidden="true">
        <path d="M8 2a4.2 4.2 0 0 0-2.4 7.65c.45.32.7.82.7 1.35h3.4c0-.53.25-1.03.7-1.35A4.2 4.2 0 0 0 8 2Z" />
        <path d="M6.4 13.5h3.2" />
      </svg>
    );
  }
  if (tone === 'warning' || tone === 'caution') {
    return (
      <svg viewBox="0 0 16 16" width="14" height="14" fill="none" stroke="currentColor" strokeWidth="1.5" strokeLinecap="round" strokeLinejoin="round" aria-hidden="true">
        <path d="M8 2.3 14 13H2L8 2.3Z" />
        <path d="M8 6.4v3.1M8 11.4h.01" />
      </svg>
    );
  }
  if (tone === 'important') {
    return (
      <svg viewBox="0 0 16 16" width="14" height="14" fill="none" stroke="currentColor" strokeWidth="1.5" strokeLinecap="round" strokeLinejoin="round" aria-hidden="true">
        <path d="M8 2.2 9.7 5.8l3.8.5-2.8 2.7.7 3.8L8 10.9 4.6 12.8l.7-3.8-2.8-2.7 3.8-.5L8 2.2Z" />
      </svg>
    );
  }
  return (
    <svg viewBox="0 0 16 16" width="14" height="14" fill="none" stroke="currentColor" strokeWidth="1.5" strokeLinecap="round" strokeLinejoin="round" aria-hidden="true">
      <circle cx="8" cy="8" r="5.8" />
      <path d="M8 7.2v3.6M8 5.1h.01" />
    </svg>
  );
};

// ---------------------------------------------------------------------------
// Clipboard helper (graceful in SSR / restricted contexts)
// ---------------------------------------------------------------------------
function useCopyFeedback() {
  const [copied, setCopied] = useState(false);
  const timerRef = useRef<number | null>(null);

  useEffect(() => () => {
    if (timerRef.current !== null && typeof window !== 'undefined') {
      window.clearTimeout(timerRef.current);
    }
  }, []);

  const copy = useCallback(async (text: string) => {
    if (!text) return;
    try {
      if (typeof navigator !== 'undefined' && navigator.clipboard?.writeText) {
        await navigator.clipboard.writeText(text);
      } else if (typeof document !== 'undefined') {
        const ta = document.createElement('textarea');
        ta.value = text;
        ta.style.position = 'fixed';
        ta.style.opacity = '0';
        document.body.appendChild(ta);
        ta.select();
        document.execCommand('copy');
        document.body.removeChild(ta);
      }
      setCopied(true);
      if (typeof window !== 'undefined') {
        if (timerRef.current !== null) window.clearTimeout(timerRef.current);
        timerRef.current = window.setTimeout(() => setCopied(false), 1800);
      }
    } catch {
      // Ignore clipboard denials cleanly
    }
  }, []);

  return { copied, copy };
}

// ---------------------------------------------------------------------------
// 1) Row-by-row Streaming Data Table Card
// ---------------------------------------------------------------------------
type HastNodeLike = {
  type?: string;
  tagName?: string;
  properties?: Record<string, unknown>;
  children?: HastNodeLike[];
};

function countTableShape(node?: HastNodeLike): { cols: number; rows: number } {
  if (!node?.children) return { cols: 0, rows: 0 };
  let cols = 0;
  let rows = 0;
  for (const child of node.children) {
    if (child.type !== 'element') continue;
    if (child.tagName === 'thead') {
      const headerRow = child.children?.find((c) => c.type === 'element' && c.tagName === 'tr');
      cols = headerRow?.children?.filter((c) => c.type === 'element' && (c.tagName === 'th' || c.tagName === 'td')).length ?? 0;
    } else if (child.tagName === 'tbody') {
      rows = child.children?.filter((c) => c.type === 'element' && c.tagName === 'tr').length ?? 0;
    }
  }
  return { cols, rows };
}

const AlexTable = memo(function AlexTable({
  children,
  node,
  className: _className,
  ...rest
}: React.JSX.IntrinsicElements['table'] & ExtraProps) {
  const { isAnimating } = useContext(StreamdownContext);
  const tableRef = useRef<HTMLTableElement>(null);
  const { copied, copy } = useCopyFeedback();
  const { cols, rows } = countTableShape(node as HastNodeLike | undefined);

  const handleCopy = useCallback(() => {
    const el = tableRef.current;
    if (!el) return;
    const data = extractTableDataFromElement(el);
    void copy(tableDataToMarkdown(data));
  }, [copy]);

  const shapeLabel =
    cols > 0
      ? `${cols} ${cols === 1 ? 'coluna' : 'colunas'} · ${rows} ${rows === 1 ? 'linha' : 'linhas'}`
      : 'Tabela';

  return (
    <section
      className={isAnimating ? 'sd-card sd-table-card is-streaming' : 'sd-card sd-table-card'}
      data-streamdown="table-wrapper"
      data-alex-card="table"
      data-rows={rows}
      data-cols={cols}
    >
      <header className="sd-table-chrome">
        <span className="sd-table-meta">
          <TableIcon />
          <span>{shapeLabel}</span>
          {isAnimating && <i className="sd-live-dot" aria-hidden="true" />}
        </span>
        <button
          type="button"
          className={copied ? 'sd-copy-btn is-copied' : 'sd-copy-btn'}
          onClick={handleCopy}
          disabled={isAnimating}
          aria-label={copied ? 'Tabela copiada' : 'Copiar tabela'}
          title={copied ? 'Tabela copiada' : 'Copiar tabela em Markdown'}
        >
          {copied ? <CheckIcon /> : <CopyIcon />}
          <span>{copied ? 'Copiado' : 'Copiar'}</span>
        </button>
      </header>
      <div className="sd-table-scroll">
        <table ref={tableRef} className="sd-table" data-streamdown="table" {...rest}>
          {children}
        </table>
      </div>
    </section>
  );
});

const AlexThead = memo(function AlexThead({
  children,
  node: _node,
  className: _className,
  ...rest
}: React.JSX.IntrinsicElements['thead'] & ExtraProps) {
  return (
    <thead className="sd-thead" data-streamdown="table-header" {...rest}>
      {children}
    </thead>
  );
});

const AlexTbody = memo(function AlexTbody({
  children,
  node: _node,
  className: _className,
  ...rest
}: React.JSX.IntrinsicElements['tbody'] & ExtraProps) {
  return (
    <tbody className="sd-tbody" data-streamdown="table-body" {...rest}>
      {children}
    </tbody>
  );
});

const AlexTr = memo(function AlexTr({
  children,
  node: _node,
  className: _className,
  ...rest
}: React.JSX.IntrinsicElements['tr'] & ExtraProps) {
  return (
    <tr className="sd-tr" data-streamdown="table-row" {...rest}>
      {children}
    </tr>
  );
});

const AlexTh = memo(function AlexTh({
  children,
  node: _node,
  className: _className,
  ...rest
}: React.JSX.IntrinsicElements['th'] & ExtraProps) {
  return (
    <th className="sd-th" data-streamdown="table-header-cell" {...rest}>
      {children}
    </th>
  );
});

function extractPlainTextChild(children: ReactNode): string | null {
  if (typeof children === 'string') return children;
  if (Array.isArray(children) && children.length === 1 && typeof children[0] === 'string') {
    return children[0];
  }
  return null;
}

const AlexTd = memo(function AlexTd({
  children,
  node: _node,
  className: _className,
  ...rest
}: React.JSX.IntrinsicElements['td'] & ExtraProps) {
  const plain = extractPlainTextChild(children);
  const badgeTone = plain ? detectStatusTone(plain) : null;
  return (
    <td className="sd-td" data-streamdown="table-cell" {...rest}>
      {badgeTone && plain ? <StatusBadgeView label={plain.trim()} tone={badgeTone} /> : children}
    </td>
  );
});

// ---------------------------------------------------------------------------
// 2) Streaming Code Cards (plus inline fallback for ```card / ```metrics)
// ---------------------------------------------------------------------------
const LANG_CLASS_RE = /language-([^\s]+)/;

function extractCodeText(children: ReactNode): string {
  if (typeof children === 'string') return children;
  if (Array.isArray(children)) return children.map(extractCodeText).join('');
  if (isValidElement<{ children?: ReactNode }>(children)) {
    return extractCodeText(children.props.children);
  }
  return '';
}

const AlexCodeBlock = memo(function AlexCodeBlock({
  code,
  language,
  isIncomplete,
}: {
  code: string;
  language: string;
  isIncomplete: boolean;
}) {
  const { copied, copy } = useCopyFeedback();
  const normalizedLang = language.trim().toLowerCase() || 'text';
  const trimmedCode = code.replace(/\n$/, '');

  // Smart Generative Cards even when rendered standalone via <AlexProse>
  if (normalizedLang === 'metrics') {
    const parsed = parseMetricsFenceBlock(trimmedCode);
    if (parsed) return <MetricGridCardView {...parsed} streaming={isIncomplete} />;
    return <MetricGridCardView items={[]} streaming={true} />;
  }

  if (normalizedLang === 'card') {
    const parsed = parseCardFenceBlock(trimmedCode);
    if (parsed) return <InfoCardView {...parsed} streaming={isIncomplete} />;
    return <InfoCardView title="Preparando cartão…" streaming={true} />;
  }

  const lineCount = trimmedCode ? trimmedCode.split('\n').length : 0;

  return (
    <section
      className={isIncomplete ? 'sd-card sd-code-card is-streaming' : 'sd-card sd-code-card'}
      data-streamdown="code-block"
      data-alex-card="code"
      data-language={normalizedLang}
      dir="ltr"
    >
      <header className="sd-code-header" data-streamdown="code-block-header" data-language={normalizedLang}>
        <span className="sd-code-header-left">
          <span className="sd-lang-pill">{normalizedLang}</span>
          {lineCount > 0 && (
            <span className="sd-code-lines">
              {lineCount} {lineCount === 1 ? 'linha' : 'linhas'}
            </span>
          )}
          {isIncomplete && <i className="sd-live-dot" aria-hidden="true" />}
        </span>
        <button
          type="button"
          className={copied ? 'sd-copy-btn is-copied' : 'sd-copy-btn'}
          data-streamdown="code-block-copy-button"
          onClick={() => void copy(trimmedCode)}
          disabled={isIncomplete || !trimmedCode}
          aria-label={copied ? 'Código copiado' : 'Copiar código'}
          title={copied ? 'Código copiado' : 'Copiar código'}
        >
          {copied ? <CheckIcon /> : <CopyIcon />}
          <span>{copied ? 'Copiado' : 'Copiar'}</span>
        </button>
      </header>
      <div className="sd-code-body" data-streamdown="code-block-body" data-language={normalizedLang}>
        <pre className="sd-code-pre">
          <code>{trimmedCode}</code>
        </pre>
      </div>
    </section>
  );
});

const AlexCode = memo(function AlexCode({
  children,
  className,
  node: _node,
  ...rest
}: React.JSX.IntrinsicElements['code'] & ExtraProps & { 'data-block'?: string }) {
  const isIncomplete = useIsCodeFenceIncomplete();
  const isBlock = 'data-block' in rest;

  if (!isBlock) {
    return (
      <code className="sd-inline-code" data-streamdown="inline-code" {...rest}>
        {children}
      </code>
    );
  }

  const match = className ? LANG_CLASS_RE.exec(className) : null;
  const language = match?.[1] ?? 'text';
  const rawCode = extractCodeText(children);

  return <AlexCodeBlock code={rawCode} language={language} isIncomplete={isIncomplete} />;
});

// ---------------------------------------------------------------------------
// 3) Smart Blockquote → Alexandria Callout Cards
// ---------------------------------------------------------------------------
type DetectedCalloutTone = Exclude<CalloutTone, 'neutral'>;

const CALLOUT_LABELS: Record<DetectedCalloutTone, string> = {
  note: 'Nota',
  tip: 'Dica',
  important: 'Importante',
  warning: 'Atenção',
  caution: 'Cuidado',
};

const BRACKET_TONE_RE = /^\s*\[!(NOTE|TIP|IMPORTANT|WARNING|CAUTION)\](?:\s*\n|\s+)?/i;
const PREFIX_TONE_RE = /^\s*(note|nota|tip|dica|important|importante|warning|aviso|aten[çc][ãa]o|caution|cuidado|perigo)\s*:\s*/i;

function mapToneWord(word: string): DetectedCalloutTone {
  const w = word.toLowerCase();
  if (w === 'tip' || w === 'dica') return 'tip';
  if (w === 'important' || w === 'importante') return 'important';
  if (w === 'warning' || w === 'aviso' || w.startsWith('aten')) return 'warning';
  if (w === 'caution' || w === 'cuidado' || w === 'perigo') return 'caution';
  return 'note';
}

function stripToneFromInlineList(nodes: ReactNode[]): { tone: DetectedCalloutTone; cleaned: ReactNode[] } | null {
  for (let i = 0; i < nodes.length; i++) {
    const item = nodes[i];
    if (item === null || item === undefined || item === false) continue;
    if (typeof item === 'string') {
      if (!item.trim()) continue;
      const bm = BRACKET_TONE_RE.exec(item);
      if (bm) {
        const rest = item.slice(bm[0].length);
        const cleaned = [...nodes];
        cleaned[i] = rest;
        return { tone: mapToneWord(bm[1]), cleaned: cleaned.filter((n) => n !== '') };
      }
      const pm = PREFIX_TONE_RE.exec(item);
      if (pm) {
        const rest = item.slice(pm[0].length);
        const cleaned = [...nodes];
        cleaned[i] = rest;
        return { tone: mapToneWord(pm[1]), cleaned: cleaned.filter((n) => n !== '') };
      }
      return null;
    }
    if (isValidElement<{ children?: ReactNode; 'data-streamdown'?: string; node?: HastNodeLike }>(item)) {
      const isStrong =
        item.type === 'strong' ||
        item.props['data-streamdown'] === 'strong' ||
        item.props.node?.tagName === 'strong';
      if (isStrong) {
        const strongText = extractCodeText(item.props.children);
        const pm = PREFIX_TONE_RE.exec(strongText);
        if (pm) {
          const remainder = strongText.slice(pm[0].length);
          const cleaned = [...nodes];
          if (remainder.trim()) {
            cleaned[i] = cloneElement(item, undefined, remainder);
          } else {
            cleaned.splice(i, 1);
            if (typeof cleaned[i] === 'string') {
              cleaned[i] = (cleaned[i] as string).replace(/^\s+/, '');
            }
          }
          return { tone: mapToneWord(pm[1]), cleaned };
        }
      }
      return null;
    }
    return null;
  }
  return null;
}

function extractCalloutFromChildren(children: ReactNode): { tone: DetectedCalloutTone; body: ReactNode[] } | null {
  const list = Children.toArray(children);
  for (let i = 0; i < list.length; i++) {
    const child = list[i];
    if (typeof child === 'string' && !child.trim()) continue;
    if (isValidElement<{ children?: ReactNode }>(child)) {
      const innerList = Children.toArray(child.props.children);
      const hit = stripToneFromInlineList(innerList);
      if (!hit) return null;
      const nextBody = [...list];
      const hasRemainingText = hit.cleaned.some((n) => (typeof n === 'string' ? n.trim().length > 0 : Boolean(n)));
      if (hasRemainingText) {
        nextBody[i] = cloneElement(child as ReactElement<{ children?: ReactNode }>, undefined, ...hit.cleaned);
      } else {
        nextBody.splice(i, 1);
      }
      return { tone: hit.tone, body: nextBody };
    }
    return null;
  }
  return null;
}

const AlexBlockquote = memo(function AlexBlockquote({
  children,
  node: _node,
  className: _className,
  ...rest
}: React.JSX.IntrinsicElements['blockquote'] & ExtraProps) {
  const detected = extractCalloutFromChildren(children);
  if (detected) {
    return (
      <aside
        className={`sd-card sd-callout sd-callout--${detected.tone}`}
        data-streamdown="blockquote"
        data-alex-card="callout"
        data-callout-tone={detected.tone}
        aria-label={CALLOUT_LABELS[detected.tone]}
      >
        <div className="sd-callout-head">
          <CalloutIcon tone={detected.tone} />
          <span className="sd-callout-title">{CALLOUT_LABELS[detected.tone]}</span>
        </div>
        <div className="sd-callout-body">{detected.body}</div>
      </aside>
    );
  }

  return (
    <blockquote
      className="sd-card sd-callout sd-callout--quote"
      data-streamdown="blockquote"
      data-alex-card="quote"
      {...rest}
    >
      {children}
    </blockquote>
  );
});

// ---------------------------------------------------------------------------
// 4) Smart Task Lists → Interactive/Status Checklist Cards
// ---------------------------------------------------------------------------
interface ChecklistContextValue {
  overrides: Record<string, boolean>;
  toggle: (key: string, next: boolean) => void;
}

const ChecklistContext = createContext<ChecklistContextValue | null>(null);

function hasClassToken(className: string | undefined, node: HastNodeLike | undefined, token: string): boolean {
  if (className && className.split(/\s+/).includes(token)) return true;
  const raw = node?.properties?.className;
  if (Array.isArray(raw)) return raw.includes(token);
  if (typeof raw === 'string') return raw.split(/\s+/).includes(token);
  return false;
}

function readTaskItemsFromHast(node?: HastNodeLike): Array<{ key: string; checked: boolean }> {
  if (!node?.children) return [];
  const out: Array<{ key: string; checked: boolean }> = [];
  let idx = 0;
  for (const child of node.children) {
    if (child.type !== 'element' || child.tagName !== 'li') continue;
    const findCheckbox = (el: HastNodeLike): boolean => {
      if (el.type === 'element' && el.tagName === 'input' && el.properties?.type === 'checkbox') {
        return Boolean(el.properties.checked);
      }
      for (const c of el.children ?? []) {
        if (c.type === 'element' && c.tagName === 'input' && c.properties?.type === 'checkbox') {
          return Boolean(c.properties.checked);
        }
        if (c.type === 'element' && c.tagName === 'p') {
          if (findCheckbox(c)) return true;
        }
      }
      return false;
    };
    const textKey = `${idx}:${extractHastText(child).trim().slice(0, 48)}`;
    out.push({ key: textKey, checked: findCheckbox(child) });
    idx++;
  }
  return out;
}

function extractHastText(node: HastNodeLike): string {
  if (node.type === 'text' && 'value' in node && typeof (node as { value?: unknown }).value === 'string') {
    return (node as { value: string }).value;
  }
  return (node.children ?? []).map(extractHastText).join('');
}

const AlexUl = memo(function AlexUl({
  children,
  className,
  node,
  ...rest
}: React.JSX.IntrinsicElements['ul'] & ExtraProps) {
  const isTaskList = hasClassToken(className, node as HastNodeLike | undefined, 'contains-task-list');
  const [overrides, setOverrides] = useState<Record<string, boolean>>({});

  const toggle = useCallback((key: string, next: boolean) => {
    setOverrides((prev) => ({ ...prev, [key]: next }));
  }, []);

  const ctx = useMemo(() => ({ overrides, toggle }), [overrides, toggle]);

  if (!isTaskList) {
    return (
      <ul className="sd-ul" data-streamdown="unordered-list" {...rest}>
        {children}
      </ul>
    );
  }

  const items = readTaskItemsFromHast(node as HastNodeLike | undefined);
  const total = items.length;
  const done = items.reduce((n, item) => n + ((overrides[item.key] ?? item.checked) ? 1 : 0), 0);
  const pct = total > 0 ? Math.round((done / total) * 100) : 0;

  let taskIndex = 0;
  const keyedChildren = Children.map(children, (child) => {
    if (!isValidElement<{ 'data-task-key'?: string }>(child)) return child;
    const item = items[taskIndex++];
    if (!item) return child;
    return cloneElement(child, { 'data-task-key': item.key });
  });

  return (
    <ChecklistContext.Provider value={ctx}>
      <section
        className="sd-card sd-checklist-card"
        data-streamdown="unordered-list"
        data-alex-card="checklist"
        data-done={done}
        data-total={total}
        aria-label="Lista de tarefas"
      >
        <header className="sd-checklist-head">
          <span className="sd-checklist-title">Checklist</span>
          <span className="sd-checklist-count">
            {done}/{total} {total === 1 ? 'concluída' : 'concluídas'}
          </span>
        </header>
        <div className="sd-checklist-track" aria-hidden="true">
          <div className="sd-checklist-fill" style={{ width: `${pct}%` }} />
        </div>
        <ul className="sd-checklist-list" {...rest}>
          {keyedChildren}
        </ul>
      </section>
    </ChecklistContext.Provider>
  );
});

function stripCheckboxFromChildren(nodes: ReactNode[]): { found: boolean; checked: boolean; cleaned: ReactNode[] } {
  const list = [...nodes];
  for (let i = 0; i < list.length; i++) {
    const child = list[i];
    if (isValidElement<{ type?: string; checked?: boolean; children?: ReactNode }>(child)) {
      if (child.type === 'input' && child.props.type === 'checkbox') {
        const checked = Boolean(child.props.checked);
        list.splice(i, 1);
        if (typeof list[i] === 'string') {
          list[i] = (list[i] as string).replace(/^\s+/, '');
        }
        return { found: true, checked, cleaned: list };
      }
      // Loose list item: checkbox may live inside the first paragraph child
      if (child.props.children) {
        const inner = stripCheckboxFromChildren(Children.toArray(child.props.children));
        if (inner.found) {
          list[i] = cloneElement(child, undefined, ...inner.cleaned);
          return { found: true, checked: inner.checked, cleaned: list };
        }
      }
    }
  }
  return { found: false, checked: false, cleaned: list };
}

const AlexLi = memo(function AlexLi({
  children,
  className,
  node,
  'data-task-key': taskKey,
  ...rest
}: React.JSX.IntrinsicElements['li'] & ExtraProps & { 'data-task-key'?: string }) {
  const checklist = useContext(ChecklistContext);
  const isTaskItem = hasClassToken(className, node as HastNodeLike | undefined, 'task-list-item');

  if (!isTaskItem) {
    return (
      <li className="sd-li" data-streamdown="list-item" {...rest}>
        {children}
      </li>
    );
  }

  const { checked: initialChecked, cleaned } = stripCheckboxFromChildren(Children.toArray(children));
  const checked = taskKey && checklist && taskKey in checklist.overrides ? checklist.overrides[taskKey] : initialChecked;

  return (
    <li
      className={checked ? 'sd-task-item is-checked' : 'sd-task-item'}
      data-streamdown="list-item"
      data-checked={checked ? 'true' : 'false'}
      {...rest}
    >
      <button
        type="button"
        role="checkbox"
        aria-checked={checked}
        aria-label={checked ? 'Marcar como pendente' : 'Marcar como concluída'}
        className={checked ? 'sd-check-box is-checked' : 'sd-check-box'}
        onClick={() => {
          if (taskKey && checklist) checklist.toggle(taskKey, !checked);
        }}
      >
        {checked ? <CheckIcon /> : null}
      </button>
      <span className="sd-task-label">{cleaned}</span>
    </li>
  );
});

// ---------------------------------------------------------------------------
// 5) Clean Editorial Section Divider
// ---------------------------------------------------------------------------
const AlexHr = memo(function AlexHr() {
  return (
    <div data-streamdown="horizontal-rule">
      <SectionDividerView />
    </div>
  );
});

/**
 * Stable module-level component overrides passed to <Streamdown components={...}>.
 * Referential stability prevents React from remounting streaming blocks.
 */
export const ALEX_STREAMDOWN_COMPONENTS: Components = {
  table: AlexTable,
  thead: AlexThead,
  tbody: AlexTbody,
  tr: AlexTr,
  th: AlexTh,
  td: AlexTd,
  code: AlexCode,
  blockquote: AlexBlockquote,
  ul: AlexUl,
  li: AlexLi,
  hr: AlexHr,
};
