import {
  Children,
  createContext,
  createRef,
  useCallback,
  useContext,
  useEffect,
  useId,
  useLayoutEffect,
  useMemo,
  useRef,
  useState,
  type Dispatch,
  type FormEvent,
  type ReactNode,
  type RefObject,
  type SetStateAction,
} from 'react';
import { getPurpose, type PurposeId } from '../data/purposes';
import { hostOf, originName, SOURCES, sourcesFor, type Source, type SourceFieldSpec, type SourceId } from '../data/sources';
import { useConnectDesk } from '../flow/useConnect';
import { repoSlug, RE_SSH_TARGET, type ConnectState } from '../lib/connect';
import { reduceMotion } from '../lib/motion';
import { SPRING_SHAPE } from '../lib/springs';
import { ArrowIcon, CloseIcon, LockIcon, TickIcon } from './icons';
import { Mark } from './Mark';

export interface WizardOutcome {
  how: 'done' | 'skip';
  connected: SourceId[];
  skipped: SourceId[];
}
export type WizardSettled = 'open' | 'done' | 'skipped';
type SlideStatus = 'pending' | 'done' | 'skipped';

const QUIET_FIELD = { spellCheck: false, autoCorrect: 'off', autoCapitalize: 'off', autoComplete: 'off', 'data-1p-ignore': '', 'data-lpignore': 'true' } as const;

export function isConnected(state: ConnectState | null, id: SourceId): boolean {
  if (!state) return false;
  if (id === 'github') return state.host.connectedRepos.length > 0;
  return (state.host.connectedSources ?? []).some((s) => s.id === id);
}

function foundOn(found: { hostname: string; discovered: SourceId[] } | null, id: SourceId): string | null {
  return found?.discovered.includes(id) ? found.hostname : null;
}

async function copyText(text: string): Promise<boolean> {
  try {
    if (window.isSecureContext && navigator.clipboard) {
      await navigator.clipboard.writeText(text);
      return true;
    }
  } catch {
    // Fallback abaixo
  }
  const area = document.createElement('textarea');
  area.value = text;
  area.setAttribute('readonly', '');
  area.style.cssText = 'position:fixed;top:0;left:0;opacity:0;pointer-events:none';
  document.body.append(area);
  area.select();
  let ok = false;
  try { ok = document.execCommand('copy'); } catch { ok = false; }
  area.remove();
  return ok;
}

const Secrets = createContext<Set<HTMLInputElement> | null>(null);

function useSecretField(ref: RefObject<HTMLInputElement | null>) {
  const bag = useContext(Secrets);
  useEffect(() => {
    const el = ref.current;
    if (!el) return;
    bag?.add(el);
    return () => {
      el.value = '';
      bag?.delete(el);
    };
  }, [bag, ref]);
}

interface PickApi {
  picked: SourceId[];
  toggle: (id: SourceId) => void;
  locked: boolean;
}
const Pick = createContext<PickApi | null>(null);

export function SourceTileView({ id }: { id: SourceId }) {
  const pick = useContext(Pick);
  const c = useConnectDesk();
  const source = SOURCES[id];
  if (!pick || !source) return null;
  const on = pick.picked.includes(id);
  const done = isConnected(c.state, id);
  const host = done ? null : foundOn(c.sshFound, id);
  return (
    <button type="button" className={on ? 'src jr-in is-on' : 'src jr-in'} aria-pressed={on} disabled={pick.locked} onClick={() => pick.toggle(id)}>
      <Mark id={source.mark} />
      <span className="src-text">
        <span className="src-name">
          <span className="src-title">{source.name}</span>
          {done && <span className="src-badge">Conectado</span>}
          {host && <span className="src-badge is-found">Encontrado em {host}</span>}
        </span>
        <span className="src-blurb">{source.blurb}</span>
      </span>
      <i className="src-dot" aria-hidden="true"><TickIcon /></i>
    </button>
  );
}

interface Primary { ready: boolean; mode: 'connect' | 'test' | 'continue' }

interface SlideApi {
  active: boolean;
  last: boolean;
  report: Dispatch<SetStateAction<Primary>>;
  bind: (fn: (() => void) | null) => void;
  advance: (status: 'done' | 'skipped') => void;
}

function usePrimary(api: SlideApi, primary: Primary, fire: () => void) {
  const latest = useRef(fire);
  latest.current = fire;
  const { active, report, bind } = api;
  const { ready, mode } = primary;
  useEffect(() => {
    if (active) report({ ready, mode });
  }, [active, report, ready, mode]);
  useEffect(() => {
    if (!active) return;
    bind(() => latest.current());
    return () => bind(null);
  }, [active, bind]);
}

const ImplicitSubmit = () => <button type="submit" className="sr-only" tabIndex={-1} aria-hidden="true" />;

function SlideHead({ source, children }: { source: Source; children?: ReactNode }) {
  const c = useConnectDesk();
  const host = isConnected(c.state, source.id) ? null : foundOn(c.sshFound, source.id);
  const line = source.hint || children || host;
  return (
    <header className="slide-head">
      <span className="slide-mark"><Mark id={source.mark} /></span>
      <h3 className="slide-name">{source.name}</h3>
      {line && (
        <p className="slide-hint">
          {source.hint}
          {children}
          {host && <span className="slide-status is-found"><i aria-hidden="true" />Encontrado em {host}</span>}
        </p>
      )}
    </header>
  );
}

function Connected({ where, children }: { where: string; children?: ReactNode }) {
  return (
    <p className="slide-ok">
      <TickIcon />
      <span className="slide-ok-text">Conectado · <b>{where}</b></span>
      {children}
    </p>
  );
}

function FailNote() {
  const c = useConnectDesk();
  if (c.sealNote?.tone !== 'bad') return null;
  return <p className="desk-note is-bad" role="alert">{c.sealNote.text}</p>;
}

function FieldRow({ spec, field, onFill }: {
  spec: SourceFieldSpec;
  field: RefObject<HTMLInputElement | null>;
  onFill: (key: string, filled: boolean) => void;
}) {
  const id = useId();
  useSecretField(field);
  return (
    <div className="fld">
      <label className="fld-l" htmlFor={id}>{spec.label}{spec.optional && <span className="fld-opt"> (opcional)</span>}</label>
      <input
        ref={field}
        id={id}
        className="fld-in"
        type={spec.secret ? 'password' : 'text'}
        inputMode={spec.secret ? undefined : 'url'}
        name={`alex-${spec.key}`}
        placeholder={spec.placeholder}
        onInput={(e) => onFill(spec.key, e.currentTarget.value.trim().length > 0)}
        {...QUIET_FIELD}
      />
    </div>
  );
}

function FieldsSlide({ source, api }: { source: Source; api: SlideApi }) {
  const c = useConnectDesk();
  const fields = useMemo(() => source.fields.map((spec) => ({ spec, ref: createRef<HTMLInputElement>() })), [source]);
  const [filled, setFilled] = useState<Record<string, boolean>>({});
  const receipt = (c.state?.host.connectedSources ?? []).find((s) => s.id === source.id) ?? null;
  const [editing, setEditing] = useState(false);
  const showFields = !receipt || editing;

  const onFill = useCallback((key: string, on: boolean) => {
    setFilled((f) => (f[key] === on ? f : { ...f, [key]: on }));
  }, []);

  const clear = () => {
    for (const { ref } of fields) if (ref.current) ref.current.value = '';
    setFilled({});
  };

  const anyFilled = source.fields.some((f) => filled[f.key]);
  const requiredFilled = source.fields.every((f) => f.optional || filled[f.key]);
  const primary: Primary = !showFields || (receipt && !anyFilled)
    ? { ready: !c.sealing, mode: 'continue' }
    : { ready: requiredFilled && anyFilled && !c.sealing, mode: 'connect' };

  const submit = async () => {
    if (c.sealing) return;
    if (primary.mode === 'continue') { api.advance('done'); return; }
    const values = fields.map(({ spec, ref }) => ({ spec, value: ref.current?.value ?? '' }));
    clear();
    if (values.some(({ spec, value }) => !spec.optional && !value.trim())) return;
    const typedUrl = values.some(({ spec, value }) => !spec.secret && hostOf(value));
    const destHost = source.destHost ?? (typedUrl ? undefined : source.defaultHost);
    let payload = values.filter(({ value }) => value.trim()).map(({ spec, value }) => ({ key: spec.key, value: value.trim() }));
    values.length = 0;
    const sent = c.connectSource({ id: source.id, label: source.name, destHost }, payload);
    payload = [];
    if (await sent) { setEditing(false); api.advance('done'); }
  };

  usePrimary(api, primary, () => void submit());

  return (
    <form className="slide" onSubmit={(e: FormEvent) => { e.preventDefault(); void submit(); }} autoComplete="off" aria-label={`Conectar ${source.name}`}>
      <SlideHead source={source} />
      {receipt && (
        <Connected where={receipt.host ?? source.destHost ?? source.name}>
          <button type="button" className="link" aria-expanded={editing} onClick={() => { clear(); setEditing((v) => !v); }}>{editing ? 'Manter' : 'Atualizar'}</button>
        </Connected>
      )}
      <div className={showFields ? 'fold' : 'fold is-closed'} inert={!showFields}>
        <div className="fold-in">
          <div className="slide-fields">
            {fields.map(({ spec, ref }) => <FieldRow key={spec.key} spec={spec} field={ref} onFill={onFill} />)}
          </div>
        </div>
      </div>
      <FailNote />
      <ImplicitSubmit />
    </form>
  );
}

function SshSlide({ source, api }: { source: Source; api: SlideApi }) {
  const c = useConnectDesk();
  const targetId = useId();
  const errorId = useId();
  const grant = c.state?.host.ssh ?? null;
  const receipt = (c.state?.host.connectedSources ?? []).find((s) => s.id === 'ssh') ?? null;
  const target = useRef<HTMLInputElement>(null);
  useSecretField(target);
  const [valid, setValid] = useState(false);
  const [editing, setEditing] = useState(false);
  const [copied, setCopied] = useState<'install' | 'revoke' | 'blocked' | null>(null);
  const linked = Boolean(receipt) && !editing;
  const found = c.sshFound;

  const asked = useRef(false);
  const { loadSshKey } = c;
  useEffect(() => {
    if (!api.active || !c.state || grant || asked.current) return;
    asked.current = true;
    void loadSshKey();
  }, [api.active, c.state, grant, loadSshKey]);

  useEffect(() => {
    if (!copied) return;
    const t = window.setTimeout(() => setCopied(null), 1800);
    return () => window.clearTimeout(t);
  }, [copied]);

  const strip = useRef<HTMLElement>(null);
  const copy = async (which: 'install' | 'revoke') => {
    if (!grant) return;
    const ok = await copyText(which === 'install' ? grant.installCommand : grant.revokeCommand);
    if (!ok && strip.current) {
      const range = document.createRange();
      range.selectNodeContents(strip.current);
      window.getSelection()?.removeAllRanges();
      window.getSelection()?.addRange(range);
    }
    setCopied(ok ? which : 'blocked');
  };

  const primary: Primary = linked ? { ready: !c.probing, mode: 'continue' } : { ready: valid && !c.probing, mode: 'test' };

  const submit = async () => {
    if (c.probing) return;
    if (primary.mode === 'continue') { api.advance('done'); return; }
    const el = target.current;
    const value = (el?.value ?? '').trim().replace(/^ssh\s+/i, '');
    if (!RE_SSH_TARGET.test(value)) return;
    if (!(await c.connectSsh(value))) return;
    if (el) el.value = '';
    setValid(false);
    setEditing(false);
    if (api.last) api.advance('done');
  };

  usePrimary(api, primary, () => void submit());

  const hostname = (found?.hostname || receipt?.host) ?? 'servidor';

  return (
    <form className="slide" onSubmit={(e: FormEvent) => { e.preventDefault(); void submit(); }} autoComplete="off" aria-label="Conectar SSH">
      <SlideHead source={source} />
      {receipt && (
        <Connected where={hostname}>
          <button type="button" className="link" aria-expanded={editing} onClick={() => setEditing((v) => !v)}>{editing ? 'Manter' : 'Trocar'}</button>
        </Connected>
      )}
      {linked && found && found.discovered.length > 0 && (
        <p className="found" aria-label={`Encontrado em ${found.hostname}`}>
          <span className="found-cap">Encontrado</span>
          {found.discovered.map((id) => (
            <span key={id} className="found-pill"><Mark id={SOURCES[id].mark} />{SOURCES[id].name}</span>
          ))}
        </p>
      )}
      <div className={linked ? 'fold is-closed' : 'fold'} inert={linked}>
        <div className="fold-in">
          <div className="slide-fields">
            <div className="fld">
              <div className="ssh-row">
                <span className="fld-l">1 · Execute no seu servidor</span>
                <button type="button" className="link" disabled={!grant} onClick={() => void copy('revoke')}>
                  {copied === 'revoke' ? 'Comando de revogação copiado ✓' : 'Revogar'}
                </button>
                <button type="button" className="ssh-copy" data-done={copied === 'install' ? '' : undefined} disabled={!grant} onClick={() => void copy('install')}>
                  {copied === 'install' ? 'Copiado ✓' : copied === 'blocked' ? 'Selecionado · copie' : 'Copiar'}
                </button>
              </div>
              {grant ? (
                <code
                  ref={strip}
                  className="ssh-cmd"
                  tabIndex={0}
                  title="Clique para copiar"
                  aria-label="Comando de uma linha que autoriza o Alex. Pressione Enter para copiar."
                  onClick={() => void copy('install')}
                  onKeyDown={(e) => { if (e.key === 'Enter') { e.preventDefault(); void copy('install'); } }}
                >
                  {grant.installCommand}
                </code>
              ) : (
                <p className="desk-wait" role="status"><span className="bt-shimmer">Preparando a chave do Alex…</span></p>
              )}
              <span className="sr-only" role="status">{copied === 'install' ? 'Comando copiado' : copied === 'revoke' ? 'Comando de revogação copiado' : ''}</span>
            </div>
            <div className="fld">
              <label className="fld-l" htmlFor={targetId}>2 · Servidor</label>
              <input
                ref={target}
                id={targetId}
                className="fld-in"
                type="text"
                inputMode="url"
                enterKeyHint="go"
                name="alex-ssh-target"
                placeholder="usuario@servidor"
                aria-describedby={c.sshError ? errorId : undefined}
                aria-invalid={c.sshError && !c.probing ? true : undefined}
                onInput={(e) => setValid(RE_SSH_TARGET.test(e.currentTarget.value.trim().replace(/^ssh\s+/i, '')))}
                {...QUIET_FIELD}
              />
              {c.probing ? (
                <p className="desk-wait" role="status"><span className="bt-shimmer">Testando SSH…</span></p>
              ) : c.sshError ? (
                <p id={errorId} className="desk-note is-bad" role="alert">{c.sshError}</p>
              ) : null}
            </div>
          </div>
        </div>
      </div>
      <ImplicitSubmit />
    </form>
  );
}

function GithubSlide({ source, api }: { source: Source; api: SlideApi }) {
  const c = useConnectDesk();
  const id = useId();
  const [text, setText] = useState('');
  const [all, setAll] = useState(false);
  const github = c.state?.host.github;
  const suggested = github?.suggestedRepos ?? [];
  const repos = c.state?.host.connectedRepos ?? [];
  const connected = new Set(repos.map((r) => r.nameWithOwner.toLowerCase()));
  const slug = repoSlug(text);
  const pending = slug ? c.pending.includes(slug.toLowerCase()) : false;

  usePrimary(api, { ready: true, mode: 'continue' }, () => api.advance(repos.length > 0 ? 'done' : 'skipped'));

  const addTyped = async (event: FormEvent) => {
    event.preventDefault();
    if (!slug || pending) return;
    if (await c.addRepos([slug])) setText('');
  };

  return (
    <div className="slide" role="group" aria-label={`Conectar ${source.name}`}>
      <SlideHead source={source}>
        {github && (
          <span className={github.authenticated ? 'slide-status is-ok' : 'slide-status'}>
            <i aria-hidden="true" />{github.authenticated ? github.account ?? 'Conectado' : 'Apenas repositórios públicos'}
          </span>
        )}
      </SlideHead>
      {suggested.length > 0 ? (
        <div className="repo-pick">
          <div className="repo-grid" role="group" aria-label="Seus repositórios" data-all={all ? '' : undefined}>
            {suggested.map((r) => {
              const key = r.nameWithOwner.toLowerCase();
              const on = connected.has(key);
              const busy = c.pending.includes(key);
              const slash = r.nameWithOwner.indexOf('/');
              return (
                <button
                  key={r.nameWithOwner}
                  type="button"
                  className={on ? 'rtile is-on' : 'rtile'}
                  aria-pressed={on}
                  aria-busy={busy || undefined}
                  title={r.description || r.nameWithOwner}
                  onClick={() => { if (!on && !busy) void c.addRepos([r.nameWithOwner]); }}
                >
                  <span className="rtile-slug"><span className="rtile-owner">{r.nameWithOwner.slice(0, slash + 1)}</span>{r.nameWithOwner.slice(slash + 1)}</span>
                  {r.isPrivate ? <LockIcon /> : <i aria-hidden="true" />}
                  <span className="rtile-state" aria-hidden="true">{busy ? <i className="spin" /> : on ? <TickIcon /> : <ArrowIcon />}</span>
                  <span className="sr-only">{r.isPrivate ? ', privado' : ''}{on ? ', conectado' : ''}</span>
                </button>
              );
            })}
          </div>
          {suggested.length > 6 && (
            <button type="button" className="link repo-more" aria-expanded={all} onClick={() => setAll((v) => !v)}>{all ? 'Menos' : `Todos (${suggested.length})`}</button>
          )}
        </div>
      ) : !c.state ? (
        <p className="desk-wait" role="status"><span className="bt-shimmer">Listando seus repositórios…</span></p>
      ) : null}
      <form className="line-field" onSubmit={addTyped} autoComplete="off">
        <Mark id="github" />
        <label className="sr-only" htmlFor={id}>Repositório, como dono/repositorio ou link do GitHub</label>
        <input
          id={id}
          value={text}
          onChange={(e) => setText(e.target.value)}
          placeholder="dono/repositorio"
          spellCheck={false}
          autoCapitalize="off"
          autoCorrect="off"
          enterKeyHint="go"
          aria-invalid={text.trim() !== '' && !slug ? true : undefined}
        />
        <button type="submit" className="line-go" disabled={!slug || pending}>
          {pending ? <i className="spin" aria-hidden="true" /> : null}
          <span>{pending ? 'Lendo' : 'Adicionar'}</span>
        </button>
      </form>
      {c.repoNote && <p className={`desk-note is-${c.repoNote.tone}`} role="status">{c.repoNote.text}</p>}
      {repos.length > 0 && (
        <ul className="receipts" aria-label="Repositórios conectados">
          {repos.map((r) => {
            const busy = c.pending.includes(r.nameWithOwner.toLowerCase());
            return (
              <li key={r.nameWithOwner} className="rcpt jr-in" title={r.description || undefined}>
                <TickIcon />
                <span className="rcpt-main">{r.nameWithOwner}{r.isPrivate && <LockIcon />}</span>
                <button type="button" className="rcpt-x" aria-label={`Desconectar ${r.nameWithOwner}`} title="Desconectar" disabled={busy} onClick={() => void c.removeRepo(r.nameWithOwner)}>
                  {busy ? <i className="spin" aria-hidden="true" /> : <CloseIcon />}
                </button>
              </li>
            );
          })}
        </ul>
      )}
    </div>
  );
}

function SourceSlide({ id, api }: { id: SourceId; api: SlideApi }) {
  const source = SOURCES[id];
  if (source.kind === 'github') return <GithubSlide source={source} api={api} />;
  if (source.kind === 'ssh') return <SshSlide source={source} api={api} />;
  return <FieldsSlide source={source} api={api} />;
}

interface Pane { at: number; dir: 1 | -1; n: number; moved: boolean }

const SLIDE_MS = SPRING_SHAPE.duration;

const GO_LABELS: Record<Primary['mode'], [next: string, last: string]> = {
  connect: ['Conectar e avançar', 'Conectar e concluir'],
  test: ['Testar e conectar', 'Testar e concluir'],
  continue: ['Próximo', 'Concluir'],
};

export function ConnectWizardView({ origin, purpose, folded, settled, children, onBegin, onFinish }: {
  origin: string;
  purpose: PurposeId | null;
  folded: boolean;
  settled: WizardSettled;
  children?: ReactNode;
  onBegin: (sources: SourceId[]) => Promise<void>;
  onFinish: (outcome: WizardOutcome) => void;
}) {
  const c = useConnectDesk();
  const order = sourcesFor(origin);
  const bag = useMemo(() => new Set<HTMLInputElement>(), []);
  const [picked, setPicked] = useState<SourceId[]>([]);
  const [walk, setWalk] = useState<SourceId[]>([]);
  const [status, setStatus] = useState<Partial<Record<SourceId, SlideStatus>>>({});
  const [pane, setPane] = useState<Pane>({ at: -1, dir: 1, n: 0, moved: false });
  const [leaving, setLeaving] = useState<Pane | null>(null);
  const [primary, setPrimary] = useState<Primary>({ ready: false, mode: 'connect' });
  const [tuning, setTuning] = useState(false);
  const fire = useRef<(() => void) | null>(null);
  const bind = useCallback((fn: (() => void) | null) => { fire.current = fn; }, []);
  const open = settled === 'open' && !folded;
  const openNow = useRef(open);
  openNow.current = open;
  const where = [originName(origin), purpose ? getPurpose(purpose)?.label : null].filter(Boolean).join(' · ');

  const wipe = useCallback(() => {
    for (const el of bag) el.value = '';
  }, [bag]);

  useEffect(() => { if (!open) wipe(); }, [open, wipe]);

  useEffect(() => {
    if (!leaving) return;
    const t = window.setTimeout(() => setLeaving(null), SLIDE_MS);
    return () => window.clearTimeout(t);
  }, [leaving]);

  const current = useRef<HTMLDivElement>(null);
  const [height, setHeight] = useState<number | null>(null);
  useLayoutEffect(() => {
    const el = current.current;
    if (!el) return;
    const measure = () => setHeight(el.offsetHeight);
    measure();
    const ro = new ResizeObserver(measure);
    ro.observe(el);
    return () => ro.disconnect();
  }, [pane.n]);

  const go = (to: number) => {
    if (to === pane.at || !openNow.current) return;
    wipe();
    c.clearNotes();
    setPrimary({ ready: false, mode: 'connect' });
    setLeaving(reduceMotion() ? null : pane);
    setPane({ at: to, dir: to > pane.at ? 1 : -1, n: pane.n + 1, moved: true });
  };

  const finish = (how: 'done' | 'skip', statuses: Partial<Record<SourceId, SlideStatus>>) => {
    if (!open || tuning) return;
    wipe();
    const connected = how === 'done' ? walk.filter((id) => statuses[id] === 'done') : [];
    const skipped = how === 'done' ? walk.filter((id) => statuses[id] !== 'done') : [];
    onFinish({ how, connected, skipped });
  };

  const advance = (s: 'done' | 'skipped') => {
    const id = walk[pane.at];
    if (!id || !open) return;
    const next = { ...status, [id]: s };
    setStatus(next);
    if (pane.at >= walk.length - 1) finish('done', next);
    else go(pane.at + 1);
  };

  const begin = async () => {
    const next = order.filter((id) => picked.includes(id));
    if (!next.length || tuning || !open) return;
    setWalk(next);
    setStatus((s) => Object.fromEntries(next.map((id) => [id, s[id] ?? 'pending'])));
    setTuning(true);
    try {
      await onBegin(next);
    } catch {
      // erro já exibido acima
    } finally {
      setTuning(false);
    }
    go(0);
  };

  const locked = !open || tuning;
  const pick: PickApi = {
    picked,
    locked,
    toggle: (id) => setPicked((p) => (p.includes(id) ? p.filter((x) => x !== id) : [...p, id])),
  };
  const allPicked = order.every((id) => picked.includes(id));
  const tileCount = Children.toArray(children).length;

  const renderPane = (p: Pane, active: boolean) => {
    if (p.at < 0) {
      return (
        <div className="wz-pick">
          <header className="wz-head">
            <span className="wz-cap">Conectável em {where}</span>
            <i className="wz-rule" aria-hidden="true" />
            {tileCount > 1 && !allPicked && (
              <button type="button" className="link" disabled={!active || locked} onClick={() => setPicked(order)}>Selecionar tudo</button>
            )}
            {picked.length > 0 && (
              <button type="button" className="link" disabled={!active || locked} onClick={() => setPicked([])}>Limpar</button>
            )}
          </header>
          <Pick.Provider value={pick}>
            <div className="src-grid" role="group" aria-label="Fontes de dados para conectar">{children}</div>
          </Pick.Provider>
        </div>
      );
    }
    const id = walk[p.at];
    const api: SlideApi = { active, last: p.at === walk.length - 1, report: setPrimary, bind, advance };
    return id ? <SourceSlide id={id} api={api} /> : null;
  };

  const stage: 'pick' | 'walk' = pane.at < 0 ? 'pick' : 'walk';
  const at = pane.at;
  const last = at === walk.length - 1;
  const busy = c.sealing || c.probing;
  const goLabel = c.probing ? 'Testando SSH…' : c.sealing ? 'Conectando…' : GO_LABELS[primary.mode][last ? 1 : 0];
  const enter = pane.moved ? (pane.dir > 0 ? 'fwd' : 'back') : undefined;

  const strip = useRef<HTMLOListElement>(null);
  useEffect(() => {
    const list = strip.current;
    const pill = list?.querySelector<HTMLElement>('[aria-current="step"]');
    if (!list || !pill) return;
    const left = pill.offsetLeft - (list.clientWidth - pill.offsetWidth) / 2;
    list.scrollTo({ left: Math.max(0, left), behavior: reduceMotion() ? 'auto' : 'smooth' });
  }, [at]);
  const moving = !open || busy;

  return (
    <div className={folded ? 'fold is-closed' : 'fold'} inert={folded}>
      <div className="fold-in">
        <div className="fold-pad">
          <Secrets.Provider value={bag}>
            <section className="wz" aria-label="Etapa II · Conectar somente leitura" data-stage={stage} aria-busy={tuning || undefined}>
              <div className={stage === 'walk' ? 'fold' : 'fold is-closed'} inert={stage !== 'walk'}>
                <div className="fold-in">
                  <nav className="wz-strip" aria-label="Etapas de conexão">
                    <ol className="wz-steps" ref={strip}>
                      {walk.map((id, i) => {
                        const s = status[id] ?? 'pending';
                        const state = i === at ? 'active' : s;
                        return (
                          <li key={id}>
                            <button type="button" className="wz-step" data-state={state} aria-current={i === at ? 'step' : undefined} disabled={moving} onClick={() => go(i)}>
                              <span className="wz-step-n">{s === 'done' ? <TickIcon /> : i + 1}</span>
                              <span className="wz-step-name">{SOURCES[id].short ?? SOURCES[id].name}</span>
                              <span className="sr-only">{s === 'done' ? ', conectado' : s === 'skipped' ? ', pulado' : ''}</span>
                            </button>
                          </li>
                        );
                      })}
                    </ol>
                    <span className="wz-count" aria-live="polite">{at >= 0 ? `${at + 1} de ${walk.length}` : ''}</span>
                  </nav>
                </div>
              </div>

              <div className="wz-view" style={height === null ? undefined : { height: height + 12 }}>
                {leaving && (
                  <div key={`p${leaving.n}`} className="wz-pane is-leaving" data-dir={pane.dir > 0 ? 'fwd' : 'back'} inert aria-hidden="true">
                    {renderPane(leaving, false)}
                  </div>
                )}
                <div key={`p${pane.n}`} ref={current} className="wz-pane" data-enter={enter}>
                  {renderPane(pane, true)}
                </div>
              </div>

              <footer className="wz-foot">
                {stage === 'pick' ? (
                  <>
                    <button type="button" className="link" disabled={locked} onClick={() => finish('skip', status)}>Pular por enquanto</button>
                    <div className="wz-acts">
                      <button type="button" className="wz-go" disabled={locked || picked.length === 0} onClick={() => void begin()}>
                        {tuning ? <i className="spin" aria-hidden="true" /> : null}
                        <span>{tuning ? 'Ajustando módulos…' : picked.length ? `Avançar · Conectar ${picked.length}` : 'Selecione uma ou mais'}</span>
                        {picked.length > 0 && !tuning && <ArrowIcon />}
                      </button>
                    </div>
                  </>
                ) : (
                  <>
                    <button type="button" className="wz-back" disabled={moving} onClick={() => go(at - 1)}>
                      <span aria-hidden="true">←</span> Voltar
                    </button>
                    <div className="wz-acts">
                      <button type="button" className="wz-quiet" disabled={moving} onClick={() => advance('skipped')}>Pular</button>
                      <button type="button" className="wz-go" disabled={!open || !primary.ready || busy} onClick={() => fire.current?.()}>
                        {busy ? <i className="spin" aria-hidden="true" /> : null}
                        <span>{goLabel}</span>
                        {!busy && <ArrowIcon />}
                      </button>
                    </div>
                  </>
                )}
              </footer>
            </section>
          </Secrets.Provider>
        </div>
      </div>
    </div>
  );
}
