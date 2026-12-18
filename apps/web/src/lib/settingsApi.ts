/**
 * Dynamic Settings Ontology API client (`alex.setting.v1` / `alex.settings.v1`).
 *
 * Strictly zero tokens in URL query params or `localStorage`; all mutations use
 * same-origin session cookie + `X-Alex-Csrf` header and hot-reload over SSE.
 */

export const SETTING_SCHEMA_V1 = 'alex.setting.v1' as const;
export const SETTINGS_SNAPSHOT_SCHEMA_V1 = 'alex.settings.v1' as const;

export type SettingSource = 'builtin' | 'repo';
export type SettingScope = 'owner' | 'session' | 'all';

export interface SettingOption {
  value: string;
  label: string;
  hint?: string;
}

export type SettingFieldControl =
  | { kind: 'boolean'; key: string; label: string; hint?: string }
  | { kind: 'enum'; key: string; label: string; options: SettingOption[]; hint?: string }
  | { kind: 'range'; key: string; label: string; min: number; max: number; step?: number; unit?: string; hint?: string }
  | { kind: 'color'; key: string; label: string; contrast_against?: string; min_ratio?: number; hint?: string }
  | { kind: 'text'; key: string; label: string; max_len?: number; placeholder?: string; hint?: string };

export type SettingControl =
  | { kind: 'boolean' }
  | { kind: 'enum'; options: SettingOption[] }
  | { kind: 'range'; min: number; max: number; step?: number; unit?: string }
  | { kind: 'color'; contrast_against_hex?: string; min_ratio?: number }
  | { kind: 'text'; max_len?: number; placeholder?: string }
  | { kind: 'compound'; fields: SettingFieldControl[] };

export type SettingBinding =
  | { target: 'css_var'; name: string; from?: string; template?: string }
  | { target: 'dom_attr'; name: string; from?: string }
  | { target: 'runtime_knob'; key: string; from?: string }
  | { target: 'prompt_context'; template: string };

export interface SettingDefinition {
  schema: string;
  id: string;
  category: string;
  label: string;
  description: string;
  scope?: SettingScope;
  control: SettingControl;
  default: unknown;
  bindings: SettingBinding[];
  card_id?: string | null;
}

export interface SettingEntry {
  source: SettingSource;
  overrides_builtin: boolean;
  definition: SettingDefinition;
  value: unknown;
}

export interface SettingsSnapshot {
  schema: string;
  seq: number;
  head_sha: string | null;
  commit_count: number;
  settings: SettingEntry[];
}

export interface SettingsSseEvent {
  seq: number;
  kind: string;
  setting_id: string;
  snapshot: SettingsSnapshot;
}

export interface SettingsApiResult<T> {
  ok: boolean;
  status: number;
  data?: T;
  error?: string;
}

function makeHeaders(csrfToken?: string, jsonBody = false): Record<string, string> {
  const h: Record<string, string> = { accept: 'application/json' };
  if (jsonBody) h['content-type'] = 'application/json';
  if (csrfToken) h['X-Alex-Csrf'] = csrfToken;
  return h;
}

export async function fetchSettingsSnapshot(): Promise<SettingsApiResult<SettingsSnapshot>> {
  try {
    const res = await fetch('/_alex/settings', {
      cache: 'no-store',
      credentials: 'same-origin',
      headers: { accept: 'application/json' },
    });
    const body = (await res.json().catch(() => ({}))) as SettingsSnapshot & { error?: string };
    if (!res.ok) return { ok: false, status: res.status, error: body.error ?? `HTTP ${res.status}` };
    return { ok: true, status: res.status, data: body };
  } catch (err) {
    return { ok: false, status: 0, error: err instanceof Error ? err.message : 'network error' };
  }
}

export async function patchSettingValue(
  id: string,
  value: unknown,
  csrfToken?: string,
  commitMessage?: string,
): Promise<SettingsApiResult<SettingsSnapshot>> {
  try {
    const res = await fetch(`/_alex/settings/${encodeURIComponent(id)}/value`, {
      method: 'PATCH',
      credentials: 'same-origin',
      headers: makeHeaders(csrfToken, true),
      body: JSON.stringify({
        value,
        ...(commitMessage ? { commit_message: commitMessage } : {}),
      }),
    });
    const body = (await res.json().catch(() => ({}))) as SettingsSnapshot & { error?: string };
    if (!res.ok) return { ok: false, status: res.status, error: body.error ?? `HTTP ${res.status}` };
    return { ok: true, status: res.status, data: body };
  } catch (err) {
    return { ok: false, status: 0, error: err instanceof Error ? err.message : 'network error' };
  }
}

export async function upsertSettingDefinition(
  id: string,
  definition: SettingDefinition,
  opts?: { value?: unknown; csrfToken?: string; commitMessage?: string },
): Promise<SettingsApiResult<SettingsSnapshot>> {
  try {
    const res = await fetch(`/_alex/settings/${encodeURIComponent(id)}`, {
      method: 'PUT',
      credentials: 'same-origin',
      headers: makeHeaders(opts?.csrfToken, true),
      body: JSON.stringify({
        definition,
        ...(opts?.value !== undefined ? { value: opts.value } : {}),
        ...(opts?.commitMessage ? { commit_message: opts.commitMessage } : {}),
      }),
    });
    const body = (await res.json().catch(() => ({}))) as SettingsSnapshot & { error?: string };
    if (!res.ok) return { ok: false, status: res.status, error: body.error ?? `HTTP ${res.status}` };
    return { ok: true, status: res.status, data: body };
  } catch (err) {
    return { ok: false, status: 0, error: err instanceof Error ? err.message : 'network error' };
  }
}

export async function deleteSettingDefinition(
  id: string,
  csrfToken?: string,
): Promise<SettingsApiResult<SettingsSnapshot>> {
  try {
    const res = await fetch(`/_alex/settings/${encodeURIComponent(id)}`, {
      method: 'DELETE',
      credentials: 'same-origin',
      headers: makeHeaders(csrfToken, false),
    });
    const body = (await res.json().catch(() => ({}))) as SettingsSnapshot & { error?: string };
    if (!res.ok) return { ok: false, status: res.status, error: body.error ?? `HTTP ${res.status}` };
    return { ok: true, status: res.status, data: body };
  } catch (err) {
    return { ok: false, status: 0, error: err instanceof Error ? err.message : 'network error' };
  }
}

export function subscribeSettingsEvents(handlers: {
  onSnapshot: (snap: SettingsSnapshot) => void;
  onEvent?: (ev: SettingsSseEvent) => void;
  onStatus?: (connected: boolean) => void;
}): () => void {
  if (typeof EventSource === 'undefined') {
    return () => {};
  }
  const es = new EventSource('/_alex/settings/events', { withCredentials: true });
  es.onopen = () => handlers.onStatus?.(true);
  es.onerror = () => handlers.onStatus?.(false);

  es.addEventListener('snapshot', (e) => {
    try {
      const snap = JSON.parse((e as MessageEvent).data) as SettingsSnapshot;
      if (snap && Array.isArray(snap.settings)) {
        handlers.onSnapshot(snap);
      }
    } catch {
      // ignore malformed frame
    }
  });

  es.addEventListener('settings', (e) => {
    try {
      const ev = JSON.parse((e as MessageEvent).data) as SettingsSseEvent;
      if (ev?.snapshot && Array.isArray(ev.snapshot.settings)) {
        handlers.onSnapshot(ev.snapshot);
        handlers.onEvent?.(ev);
      }
    } catch {
      // ignore malformed frame
    }
  });

  return () => {
    es.close();
  };
}
