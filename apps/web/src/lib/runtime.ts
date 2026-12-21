import { missingModelAccess } from './modelAccess';
import { useEffect, useState } from 'react';
import { computeTelemetry, detectLocale, energyNoteStats, energyNoteSystem, sanitizeEnergyNote, type TurnTelemetry } from './telemetry';

/**
 * The client for the permanent runtime (`alex-serve`). Both paths are
 * same-origin: Vite proxies `/_alex` and `/v1` to the daemon and adds auth.
 */

// ---------------------------------------------------------------------------
// GET /_alex/healthz
// ---------------------------------------------------------------------------
export interface Healthz {
  schema: string;
  status: string;
  gen_id: string;
  boot_id: string;
  repo_commit: string;
  uptime_s: number;
  ts: string;
}

export type RuntimeStatus =
  | { state: 'connecting' }
  | { state: 'live' | 'degraded'; health: Healthz; checkedAt: number; latencyMs: number }
  | { state: 'offline'; reason: string; checkedAt: number };

const HEALTH_PATH = '/_alex/healthz';
const HEALTH_TIMEOUT_MS = 3000;

function isHealthz(value: unknown): value is Healthz {
  if (typeof value !== 'object' || value === null) return false;
  const v = value as Record<string, unknown>;
  return typeof v.schema === 'string' && v.schema.startsWith('alex.healthz.') && typeof v.status === 'string' && typeof v.gen_id === 'string';
}

export async function fetchHealthz(signal?: AbortSignal): Promise<Healthz> {
  const res = await fetch(HEALTH_PATH, { cache: 'no-store', headers: { accept: 'application/json' }, signal });
  if (!res.ok) throw new Error(`healthz respondeu ${res.status}`);
  const body: unknown = await res.json().catch(() => null);
  if (!isHealthz(body)) throw new Error('healthz respondeu sem alex.healthz');
  return body;
}

/** Poll healthz while the tab is visible. One check at a time; a slow check is a failed check. */
export function useRuntime(intervalMs = 5000): RuntimeStatus {
  const [status, setStatus] = useState<RuntimeStatus>({ state: 'connecting' });

  useEffect(() => {
    let stopped = false;
    let timer: number | undefined;
    let inFlight: AbortController | null = null;

    const check = async () => {
      window.clearTimeout(timer);
      inFlight?.abort();
      const controller = new AbortController();
      inFlight = controller;
      const timeout = window.setTimeout(() => controller.abort(), HEALTH_TIMEOUT_MS);
      const started = performance.now();
      let next: RuntimeStatus;
      try {
        const health = await fetchHealthz(controller.signal);
        next = { state: health.status === 'ok' ? 'live' : 'degraded', health, checkedAt: Date.now(), latencyMs: Math.round(performance.now() - started) };
      } catch (err) {
        if (stopped || inFlight !== controller) return; // superseded, not a verdict
        next = { state: 'offline', reason: controller.signal.aborted ? 'sem resposta em 3s' : err instanceof Error ? err.message : 'inacessível', checkedAt: Date.now() };
      } finally {
        window.clearTimeout(timeout);
      }
      if (stopped || inFlight !== controller) return;
      setStatus(next);
      if (!document.hidden) timer = window.setTimeout(check, intervalMs);
    };

    const onVisibility = () => { if (!document.hidden) void check(); else window.clearTimeout(timer); };
    document.addEventListener('visibilitychange', onVisibility);
    void check();
    return () => {
      stopped = true;
      window.clearTimeout(timer);
      inFlight?.abort();
      document.removeEventListener('visibilitychange', onVisibility);
    };
  }, [intervalMs]);

  return status;
}

// ---------------------------------------------------------------------------
// POST /v1/chat/completions (streamed)
// ---------------------------------------------------------------------------
export interface ChatMessage { role: 'system' | 'user' | 'assistant'; content: string }

export interface LiveChildMeta {
  child_id: string;
  label: string;
  kind: string;
  slot?: string;
  task_preview?: string;
}

export type LiveToolEvent =
  | {
      type: 'tool_started';
      call_id: string;
      tool: string;
      args_preview: string;
      child?: LiveChildMeta | null;
    }
  | {
      type: 'tool_finished';
      call_id: string;
      tool: string;
      ok: boolean;
      duration_ms: number;
      output_preview: string;
      child?: LiveChildMeta | null;
    }
  | {
      type: 'child_started';
      child_id: string;
      label: string;
      kind: string;
      task: string;
      slot_id?: string | null;
    }
  | {
      type: 'child_delta';
      child_id: string;
      text_delta?: string | null;
      reasoning_delta?: string | null;
    }
  | {
      type: 'child_tool_started';
      child_id: string;
      call_id: string;
      tool: string;
      args_preview: string;
      slot_id?: string | null;
    }
  | {
      type: 'child_tool_finished';
      child_id: string;
      call_id: string;
      tool: string;
      ok: boolean;
      duration_ms: number;
      output_preview: string;
      slot_id?: string | null;
    }
  | {
      type: 'child_finished';
      child_id: string;
      status: string;
      ok: boolean;
      summary: string;
      duration_ms: number;
      slot_id?: string | null;
    };

export interface ChatOptions {
  messages: ChatMessage[];
  model?: string;
  signal?: AbortSignal;
  /** Fires on each reasoning delta: the runtime is thinking, nothing to show yet. */
  onReasoning?: () => void;
  /** Fires with the full answer so far on each content delta. */
  onText?: (text: string) => void;
  /** Fires on live tool_started / tool_finished SSE events (including spawned child metadata). */
  onToolEvent?: (event: LiveToolEvent) => void;
}

export interface ChatResult { text: string; model: string; telemetry: TurnTelemetry }

/** Why the runtime could not answer. `kind` picks the fallback wording. */
export class RuntimeError extends Error {
  constructor(public kind: 'modelAccess' | 'unreachable' | 'refused' | 'silent', message: string) {
    super(message);
    this.name = 'RuntimeError';
  }
}

export const CHAT_MODEL: string = import.meta.env.VITE_ALEX_MODEL || 'alex';
const CHAT_PATH = '/v1/chat/completions';
const IDLE_TIMEOUT_MS = 45_000;

/** The routes offered in the composer. `alex` is the default: it routes itself. */
export const MODEL_CHOICES = [
  { id: 'alex', hint: 'Roteamento automático' },
  { id: 'alex-talk', hint: 'Conversa rápida' },
  { id: 'alex-code', hint: 'Código e ferramentas' },
  { id: 'alex-eco', hint: 'Baixo consumo' },
] as const;
export type ModelId = (typeof MODEL_CHOICES)[number]['id'];
export const DEFAULT_MODEL: ModelId = 'alex';
export const isModelId = (value: unknown): value is ModelId => MODEL_CHOICES.some((m) => m.id === value);

interface Usage {
  prompt_tokens?: number;
  completion_tokens?: number;
  total_tokens?: number;
  prompt_tokens_details?: { cached_tokens?: number } | null;
}

interface ChatChunk {
  model?: string;
  error?: { message?: string } | string;
  usage?: Usage | null;
  alex_event?: LiveToolEvent | null;
  choices?: { delta?: { content?: string | null; reasoning_content?: string | null }; message?: { content?: string | null }; finish_reason?: string | null }[];
}

const count = (n: unknown): number | null => (typeof n === 'number' && Number.isFinite(n) && n >= 0 ? n : null);

const errorText = (e: ChatChunk['error']): string => (typeof e === 'string' ? e : e?.message || 'o runtime relatou um erro');

export async function streamChat({ messages, model = CHAT_MODEL, signal, onReasoning, onText, onToolEvent }: ChatOptions): Promise<ChatResult> {
  // One controller for the caller's cancel and our own idle timeout.
  const controller = new AbortController();
  const cancel = () => controller.abort();
  signal?.addEventListener('abort', cancel, { once: true });
  if (signal?.aborted) controller.abort();
  let idle = false;
  let timer = 0;
  const touch = () => {
    window.clearTimeout(timer);
    timer = window.setTimeout(() => { idle = true; controller.abort(); }, IDLE_TIMEOUT_MS);
  };

  const promptChars = messages.reduce((n, m) => n + m.content.length, 0);
  const lastUser = [...messages].reverse().find((m) => m.role === 'user');
  const locale = detectLocale(lastUser?.content ?? '');

  // One request. `finish` is the runtime's own reason for ending the stream.
  const attempt = async (): Promise<ChatResult & { finish: string | null }> => {
    touch();
    const startedAt = performance.now();
    let firstTokenMs: number | null = null;
    let deltaChunks = 0;
    let reasoningChars = 0;
    let usage: Usage | null = null;
    const mark = () => { if (firstTokenMs === null) firstTokenMs = performance.now() - startedAt; };

    let res: Response;
    try {
      res = await fetch(CHAT_PATH, {
        method: 'POST',
        headers: { 'content-type': 'application/json', accept: 'text/event-stream' },
        body: JSON.stringify({ model, stream: true, stream_options: { include_usage: true }, messages }),
        signal: controller.signal,
      });
    } catch (err) {
      if (signal?.aborted) throw err;
      throw new RuntimeError('unreachable', idle ? 'sem resposta do runtime' : 'o runtime está inacessível');
    }

    if (!res.ok) {
      const body = (await res.json().catch(() => null)) as ChatChunk | null;
      if (missingModelAccess(res.status, body?.error)) throw new RuntimeError('modelAccess', 'unauthenticated');
      // A gateway error from the dev proxy means the daemon itself is down.
      const kind = res.status === 502 || res.status === 503 || res.status === 504 || (res.status === 500 && !body) ? 'unreachable' : 'refused';
      throw new RuntimeError(kind, body?.error ? errorText(body.error) : `o runtime respondeu ${res.status}`);
    }

    let text = '';
    let answeredBy: string | null = null;
    let finish: string | null = null;
    const take = (chunk: ChatChunk) => {
      if (chunk.error) throw new RuntimeError('refused', errorText(chunk.error));
      if (chunk.model) answeredBy = chunk.model;
      if (chunk.usage) usage = chunk.usage;
      if (
        chunk.alex_event &&
        (chunk.alex_event.type === 'tool_started' ||
          chunk.alex_event.type === 'tool_finished' ||
          chunk.alex_event.type === 'child_started' ||
          chunk.alex_event.type === 'child_delta' ||
          chunk.alex_event.type === 'child_tool_started' ||
          chunk.alex_event.type === 'child_tool_finished' ||
          chunk.alex_event.type === 'child_finished')
      ) {
        mark();
        onToolEvent?.(chunk.alex_event);
      }
      const choice = chunk.choices?.[0];
      if (choice?.finish_reason) finish = choice.finish_reason;
      const thought = choice?.delta?.reasoning_content;
      if (thought) { mark(); deltaChunks++; reasoningChars += thought.length; onReasoning?.(); }
      const piece = choice?.delta?.content ?? choice?.message?.content;
      if (piece) { mark(); deltaChunks++; text += piece; onText?.(text); }
    };

    if (!res.headers.get('content-type')?.includes('text/event-stream') || !res.body) {
      take((await res.json()) as ChatChunk);
    } else {
      const reader = res.body.pipeThrough(new TextDecoderStream()).getReader();
      let buffer = '';
      try {
        for (;;) {
          const { done, value } = await reader.read();
          if (done) break;
          touch();
          buffer += value;
          const lines = buffer.split('\n');
          buffer = lines.pop() ?? '';
          for (const line of lines) {
            if (!line.startsWith('data:')) continue;
            const data = line.slice(5).trim();
            if (!data || data === '[DONE]') continue;
            let chunk: ChatChunk;
            try { chunk = JSON.parse(data) as ChatChunk; } catch { continue; }
            take(chunk);
          }
        }
      } catch (err) {
        if (err instanceof RuntimeError || signal?.aborted) throw err;
        // A stream that dies after it has said something is still an answer.
        if (!text) throw new RuntimeError('unreachable', idle ? 'o runtime ficou em silêncio' : 'a transmissão foi interrompida');
      }
    }

    const elapsedMs = performance.now() - startedAt;
    const u = usage as Usage | null;
    const telemetry = computeTelemetry({
      requested: model,
      served: answeredBy,
      locale,
      promptTokens: count(u?.prompt_tokens),
      completionTokens: count(u?.completion_tokens),
      cachedTokens: count(u?.prompt_tokens_details?.cached_tokens),
      promptChars,
      contentChars: text.length,
      reasoningChars,
      deltaChunks,
      firstTokenMs,
      elapsedMs,
    });
    return { text, model: answeredBy ?? model, finish, telemetry };
  };

  try {
    let result = await attempt();
    // alex-serve can end a stream at once with finish_reason "cancelled" and no tokens
    // when another request is in flight. Nothing was produced, so asking again is safe. Once.
    if (!result.text.trim() && result.finish === 'cancelled') result = await attempt();
    if (!result.text.trim()) {
      throw new RuntimeError('silent', result.finish === 'cancelled' ? 'o runtime cancelou a solicitação' : 'o runtime respondeu vazio');
    }
    return { text: result.text, model: result.model, telemetry: result.telemetry };
  } finally {
    window.clearTimeout(timer);
    signal?.removeEventListener('abort', cancel);
  }
}

// ---------------------------------------------------------------------------
// POST /v1/chat/completions (one closing sentence about the turn's energy)
// ---------------------------------------------------------------------------
const ENERGY_NOTE_TIMEOUT_MS = 6000;

/**
 * Alex writes one sentence about what the turn just cost, from the measured
 * numbers alone. Never throws: any failure, timeout or unusable answer is null,
 * and the strip simply shows without a note.
 */
export async function fetchEnergyNote(telemetry: TurnTelemetry, signal?: AbortSignal): Promise<string | null> {
  if (signal?.aborted) return null;
  const controller = new AbortController();
  const cancel = () => controller.abort();
  signal?.addEventListener('abort', cancel, { once: true });
  const timer = window.setTimeout(cancel, ENERGY_NOTE_TIMEOUT_MS);
  try {
    const res = await fetch(CHAT_PATH, {
      method: 'POST',
      headers: { 'content-type': 'application/json', accept: 'application/json' },
      body: JSON.stringify({
        model: telemetry.route,
        messages: [
          { role: 'system', content: energyNoteSystem(telemetry.locale) },
          { role: 'user', content: JSON.stringify(energyNoteStats(telemetry)) },
        ],
        stream: false,
        max_tokens: 96,
        temperature: 0.85,
        reasoning_effort: 'none',
        chat_template_kwargs: { enable_thinking: false },
      }),
      signal: controller.signal,
    });
    if (!res.ok) return null;
    const body = (await res.json().catch(() => null)) as ChatChunk | null;
    return sanitizeEnergyNote(body?.choices?.[0]?.message?.content);
  } catch {
    return null;
  } finally {
    window.clearTimeout(timer);
    signal?.removeEventListener('abort', cancel);
  }
}
