import { createContext, useCallback, useContext, useMemo, useRef, useState } from 'react';
import { asSourceId, type SourceId } from '../data/sources';
import {
  connectRepos,
  connectSourceFields,
  connectSsh as connectSshCall,
  disconnectRepo,
  disconnectSourceById,
  enablePlugins as enablePluginsCall,
  exploreSshStream,
  fetchConnectState,
  fetchSshKey,
  repoSlug,
  sealDiscoveredServices,
  type ConnectState,
  type EnablePluginsRequest,
  type EnablePluginsResult,
  type ExploreReport,
  type ExploreSshResult,
  type ExploreStep,
  type SourceField,
  type SourceTarget,
  type SshGrant,
  type SshSealResult,
  type VaultSnapshot,
} from '../lib/connect';

export interface Note { tone: 'ok' | 'bad'; text: string }

/** What the last SSH test found on the server: its name and the data points running there. */
export interface SshFound { hostname: string; discovered: SourceId[] }

export interface ConnectView {
  /** The first read of this machine: idle until Step II is opened. */
  phase: 'idle' | 'loading' | 'ready' | 'error';
  state: ConnectState | null;
  error: string | null;
  /** Lowercased slugs being verified or released right now. */
  pending: string[];
  repoNote: Note | null;
  sealing: boolean;
  sealNote: Note | null;
  /** An SSH test is running. */
  probing: boolean;
  sshError: string | null;
  sshFound: SshFound | null;
  /** What the bridge is doing right now, for Alex's presence line. */
  activity: string | null;
}

export interface ConnectApi extends ConnectView {
  refresh: () => Promise<ConnectState | null>;
  addRepos: (inputs: string[]) => Promise<boolean>;
  removeRepo: (slug: string) => Promise<void>;
  /** Connect one data point. The caller must already have cleared its own fields. */
  connectSource: (target: SourceTarget, fields: SourceField[]) => Promise<boolean>;
  disconnectSource: (id: string) => Promise<void>;
  /** Make sure Alex's SSH key exists, for a bridge whose state came back without one. */
  loadSshKey: () => Promise<void>;
  /** Test SSH to `user@host[:port]` with Alex's key and discover what runs there. */
  connectSsh: (target: string) => Promise<boolean>;
  /** Stream a live read-only Explore task over SSH (metadata only — zero secret values). */
  exploreSsh: (options: {
    target?: string;
    depth?: 'standard' | 'deep';
    onStep?: (step: ExploreStep) => void;
    signal?: AbortSignal;
  }) => Promise<ExploreSshResult>;
  /** Explicit-consent Phase 2: seal selected discovered services directly SSH -> Alex Vault. */
  sealDiscovered: (services: SourceId[], target?: string) => Promise<SshSealResult>;
  /** Alex's tool call on himself. Throws on failure, so the caller can draw it. */
  enablePlugins: (request: EnablePluginsRequest) => Promise<EnablePluginsResult>;
  /** Forget the last repo, seal and SSH notes, e.g. when the wizard moves to another slide. */
  clearNotes: () => void;
  /** The latest state, for sequences that outlive a render. */
  current: () => ConnectState | null;
  /** The latest SSH discovery, for sequences that outlive a render. */
  found: () => SshFound | null;
  /** The latest full Explore report, for sequences that outlive a render. */
  lastExplore: () => ExploreReport | null;
}

const INITIAL: ConnectView = {
  phase: 'idle',
  state: null,
  error: null,
  pending: [],
  repoNote: null,
  sealing: false,
  sealNote: null,
  probing: false,
  sshError: null,
  sshFound: null,
  activity: null,
};

const message = (err: unknown, fallback: string): string => (err instanceof Error && err.message ? err.message : fallback);

/** The bridge reports `gh` failures verbatim; say what they mean instead. */
function repoTrouble(errors: { repo: string; error: string }[]): string {
  return `Não consigo ler ${errors.map((e) => e.repo).join(', ')} com o acesso ao GitHub desta máquina.`;
}

/**
 * Live state for Step II. One source of truth for what this machine has, what
 * is connected and what is sealed. It is shared with the json-render elements
 * through ConnectContext, so none of it — and never a secret — rides in a patch.
 */
export function useConnect(): ConnectApi {
  const [view, setView] = useState<ConnectView>(INITIAL);
  const latest = useRef(view);
  latest.current = view;

  // Mutations bump the generation so a slower refresh never overwrites them.
  const gen = useRef(0);
  const inflight = useRef<AbortController | null>(null);
  const busy = useRef<string[]>([]);

  const set = useCallback((change: Partial<ConnectView> | ((v: ConnectView) => Partial<ConnectView>)) => {
    setView((v) => ({ ...v, ...(typeof change === 'function' ? change(v) : change) }));
  }, []);

  /** Run one bridge call under a presence label. */
  const track = useCallback(async <T,>(label: string, work: () => Promise<T>): Promise<T> => {
    busy.current = [...busy.current, label];
    set({ activity: label });
    try {
      return await work();
    } finally {
      const i = busy.current.indexOf(label);
      busy.current = busy.current.filter((_, j) => j !== i);
      set({ activity: busy.current.at(-1) ?? null });
    }
  }, [set]);

  const withHost = useCallback((host: Partial<ConnectState['host']>) => {
    gen.current++;
    set((v) => (v.state ? { state: { ...v.state, host: { ...v.state.host, ...host } } } : {}));
  }, [set]);

  const withVault = useCallback((vault: VaultSnapshot) => {
    gen.current++;
    set((v) => (v.state ? { state: { ...v.state, vault } } : {}));
  }, [set]);

  const refresh = useCallback(async (): Promise<ConnectState | null> => {
    inflight.current?.abort();
    const controller = new AbortController();
    inflight.current = controller;
    const at = gen.current;
    set((v) => ({ phase: v.state ? v.phase : 'loading', error: null }));
    try {
      const next = await track('Lendo esta máquina', () => fetchConnectState(controller.signal));
      if (controller.signal.aborted) return latest.current.state;
      set((v) => {
        // A repo or seal landed while this was in flight: keep its newer facts.
        const state = at === gen.current || !v.state
          ? next
          : {
              ...next,
              vault: v.state.vault,
              host: {
                ...next.host,
                connectedRepos: v.state.host.connectedRepos,
                connectedSources: v.state.host.connectedSources,
                enabledPlugins: v.state.host.enabledPlugins,
                ssh: v.state.host.ssh ?? next.host.ssh,
                sshTarget: v.state.host.sshTarget ?? next.host.sshTarget,
                lastExplore: v.state.host.lastExplore ?? next.host.lastExplore,
              },
            };
        const rep = state.host.lastExplore;
        const sshFound = rep
          ? {
              hostname: rep.hostname,
              discovered: rep.services.map((s) => asSourceId(s.id)).filter((id): id is SourceId => id !== null && id !== 'ssh'),
            }
          : v.sshFound;
        return { phase: 'ready', state, sshFound };
      });
      return next;
    } catch (err) {
      if (controller.signal.aborted) return latest.current.state;
      set((v) => ({ phase: v.state ? 'ready' : 'error', error: message(err, 'A ponte de conexão não respondeu.') }));
      return null;
    } finally {
      if (inflight.current === controller) inflight.current = null;
    }
  }, [set, track]);

  const addRepos = useCallback(async (inputs: string[]): Promise<boolean> => {
    const slugs = [...new Set(inputs.map(repoSlug).filter((s): s is string => Boolean(s)))].slice(0, 8);
    if (!slugs.length) { set({ repoNote: { tone: 'bad', text: 'Isso não parece estar no formato dono/repositorio.' } }); return false; }
    const keys = slugs.map((s) => s.toLowerCase());
    if (keys.every((k) => latest.current.pending.includes(k))) return false;
    set((v) => ({ pending: [...new Set([...v.pending, ...keys])], repoNote: null }));
    try {
      const result = await track(slugs.length === 1 ? `Lendo ${slugs[0]}` : 'Lendo repositórios', () => connectRepos(slugs));
      withHost({ connectedRepos: result.connectedRepos });
      if (result.errors.length) set({ repoNote: { tone: 'bad', text: repoTrouble(result.errors) } });
      return result.verified.length > 0;
    } catch (err) {
      set({ repoNote: { tone: 'bad', text: message(err, 'Não consegui verificar esse repositório.') } });
      return false;
    } finally {
      set((v) => ({ pending: v.pending.filter((p) => !keys.includes(p)) }));
    }
  }, [set, track, withHost]);

  const removeRepo = useCallback(async (slug: string) => {
    const key = slug.toLowerCase();
    if (latest.current.pending.includes(key)) return;
    set((v) => ({ pending: [...v.pending, key], repoNote: null }));
    try {
      const result = await track(`Desconectando ${slug}`, () => disconnectRepo(slug));
      withHost({ connectedRepos: result.connectedRepos });
    } catch (err) {
      set({ repoNote: { tone: 'bad', text: message(err, `Não consegui desconectar ${slug}.`) } });
    } finally {
      set((v) => ({ pending: v.pending.filter((p) => p !== key) }));
    }
  }, [set, track, withHost]);

  const connectSource = useCallback(async (target: SourceTarget, fields: SourceField[]): Promise<boolean> => {
    if (latest.current.sealing) return false;
    set({ sealing: true, sealNote: null });
    try {
      const result = await track(`Conectando ${target.label}`, () => connectSourceFields(target, fields));
      withVault(result.vault);
      withHost({ connectedSources: result.connectedSources });
      set({ sealNote: { tone: 'ok', text: `Conectado · ${result.source.host ?? target.label}` } });
      return true;
    } catch (err) {
      set({ sealNote: { tone: 'bad', text: message(err, `Não foi possível conectar ${target.label}.`) } });
      return false;
    } finally {
      set({ sealing: false });
    }
  }, [set, track, withHost, withVault]);

  const loadSshKey = useCallback(async () => {
    if (latest.current.state?.host.ssh) return;
    try {
      const { publicKey, fingerprint, installCommand, revokeCommand } = await track('Gerando minha chave SSH', fetchSshKey);
      const ssh: SshGrant = { publicKey, fingerprint, installCommand, revokeCommand };
      set((v) => (v.state ? { state: { ...v.state, host: { ...v.state.host, ssh } } } : {}));
    } catch (err) {
      set({ sshError: message(err, 'Não consegui gerar minha chave SSH.') });
    }
  }, [set, track]);

  const connectSsh = useCallback(async (target: string): Promise<boolean> => {
    if (latest.current.probing) return false;
    set({ probing: true, sshError: null });
    try {
      const result = await track('Testando SSH', () => connectSshCall(target));
      withVault(result.vault);
      withHost({ connectedSources: result.connectedSources });
      const discovered = result.discovered.map(asSourceId).filter((id): id is SourceId => id !== null && id !== 'ssh');
      set({ sshFound: { hostname: result.hostname, discovered } });
      return true;
    } catch (err) {
      set({ sshError: message(err, 'O SSH não respondeu.') });
      return false;
    } finally {
      set({ probing: false });
    }
  }, [set, track, withHost, withVault]);

  const exploreSsh = useCallback(async (options: {
    target?: string;
    depth?: 'standard' | 'deep';
    onStep?: (step: ExploreStep) => void;
    signal?: AbortSignal;
  }): Promise<ExploreSshResult> => {
    set({ probing: true, sshError: null });
    try {
      const result = await track('Explorando servidor', () => exploreSshStream(options));
      withVault(result.vault);
      withHost({
        connectedSources: result.connectedSources,
        sshTarget: result.report.target,
        lastExplore: result.report,
      });
      const discovered = result.report.services
        .map((s) => asSourceId(s.id))
        .filter((id): id is SourceId => id !== null && id !== 'ssh');
      set({ sshFound: { hostname: result.report.hostname, discovered } });
      return result;
    } catch (err) {
      set({ sshError: message(err, 'A exploração SSH não foi concluída.') });
      throw err;
    } finally {
      set({ probing: false });
    }
  }, [set, track, withHost, withVault]);

  const sealDiscovered = useCallback(async (services: SourceId[], target?: string): Promise<SshSealResult> => {
    set({ sealing: true, sealNote: null });
    try {
      const result = await track('Selando no Alex Vault', () => sealDiscoveredServices(services, target));
      withVault(result.vault);
      withHost({ connectedSources: result.connectedSources });
      set({ sealNote: { tone: 'ok', text: `${result.sealed.length} serviço${result.sealed.length === 1 ? '' : 's'} selado${result.sealed.length === 1 ? '' : 's'} no Alex Vault` } });
      return result;
    } catch (err) {
      set({ sealNote: { tone: 'bad', text: message(err, 'Não foi possível selar as credenciais selecionadas no Alex Vault.') } });
      throw err;
    } finally {
      set({ sealing: false });
    }
  }, [set, track, withHost, withVault]);

  const enablePlugins = useCallback(async (request: EnablePluginsRequest): Promise<EnablePluginsResult> => {
    const result = await track('Ajustando meu motor', () => enablePluginsCall(request));
    if (Array.isArray(result.enabledPlugins)) withHost({ enabledPlugins: result.enabledPlugins });
    return result;
  }, [track, withHost]);

  const disconnectSource = useCallback(async (id: string) => {
    try {
      const result = await track('Desconectando fonte', () => disconnectSourceById(id));
      withHost({ connectedSources: result.connectedSources });
      set({ sealNote: null });
    } catch (err) {
      set({ sealNote: { tone: 'bad', text: message(err, 'Não foi possível desconectar essa fonte.') } });
    }
  }, [set, track, withHost]);

  const clearNotes = useCallback(() => set({ sealNote: null, repoNote: null, sshError: null }), [set]);

  const current = useCallback(() => latest.current.state, []);
  const found = useCallback(() => latest.current.sshFound, []);
  const lastExplore = useCallback(() => latest.current.state?.host.lastExplore ?? null, []);

  return useMemo<ConnectApi>(
    () => ({ ...view, refresh, addRepos, removeRepo, connectSource, disconnectSource, loadSshKey, connectSsh, exploreSsh, sealDiscovered, enablePlugins, clearNotes, current, found, lastExplore }),
    [view, refresh, addRepos, removeRepo, connectSource, disconnectSource, loadSshKey, connectSsh, exploreSsh, sealDiscovered, enablePlugins, clearNotes, current, found, lastExplore],
  );
}

export const ConnectContext = createContext<ConnectApi | null>(null);

export function useConnectDesk(): ConnectApi {
  const api = useContext(ConnectContext);
  if (!api) throw new Error('Connect elements must render inside ConnectContext');
  return api;
}

/** Counts a finished Step II is summarised by. */
export function connectTally(state: ConnectState | null) {
  const repos = state?.host.connectedRepos ?? [];
  const sources = state?.host.connectedSources ?? [];
  const sealed = state?.vault.entryCount ?? 0;
  return { repos, sources, sealed, ready: repos.length > 0 || sources.length > 0 || sealed > 0 };
}
