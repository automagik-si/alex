import { useEffect, useState } from 'react';
import type { LiveChildMeta } from '../lib/runtime';
import type {
  ObservabilitySpawnedChildrenConfig,
  ObservabilityToolCallsConfig,
} from '../lib/settingsRuntime';
import { TickIcon, TuneIcon } from './icons';

export interface LiveToolCallRecord {
  callId: string;
  tool: string;
  status: 'running' | 'done' | 'error';
  argsPreview: string;
  outputPreview?: string;
  durationMs?: number;
  child?: LiveChildMeta | null;
}

export interface SpawnedChildRecord {
  childId: string;
  label: string;
  kind: 'subagent' | 'workflow' | 'desktop_slot' | 'parallel_task' | string;
  slot?: string;
  taskPreview?: string;
  /** Full task prompt assigned to this sub-agent/workflow. */
  taskPrompt?: string;
  /** Live streamed response prose emitted by this sub-agent. */
  transcript?: string;
  /** Live streamed reasoning/thinking emitted by this sub-agent. */
  reasoning?: string;
  /** Final summary returned when the sub-agent finished. */
  summary?: string;
  /** Total wall-clock duration in milliseconds once finished. */
  durationMs?: number;
  /** Raw terminal status detail (e.g. completed, cancelled, max_turns_reached). */
  statusDetail?: string;
  status: 'working' | 'done' | 'error';
  calls: LiveToolCallRecord[];
}

const CHILD_KIND_LABELS: Record<string, string> = {
  subagent: 'Meeseeks · Subagente',
  desktop_slot: 'Desktop Slot',
  workflow: 'Workflow',
  parallel_task: 'Tarefa paralela',
};

function formatDuration(ms?: number): string {
  if (ms === undefined || !Number.isFinite(ms)) return '';
  if (ms < 1000) return `${Math.round(ms)}ms`;
  return `${(ms / 1000).toFixed(1)}s`;
}

export interface TurnActivityPanelProps {
  toolCalls: LiveToolCallRecord[];
  spawnedChildren: SpawnedChildRecord[];
  toolCallsConfig: ObservabilityToolCallsConfig;
  spawnedChildrenConfig: ObservabilitySpawnedChildrenConfig;
}

/**
 * Clickable inline observability for Alex's live tool calls and spawned children
 * ("Meeseeks" / subagents / parallel tasks / desktop slots), governed live by
 * `observability.tool-calls` and `observability.spawned-children`.
 * Clicking any spawned child opens its full live Sub-Agent Session Drawer.
 */
export function TurnActivityPanel({
  toolCalls,
  spawnedChildren,
  toolCallsConfig,
  spawnedChildrenConfig,
}: TurnActivityPanelProps) {
  const [openToolIds, setOpenToolIds] = useState<Record<string, boolean>>(() =>
    toolCallsConfig.expandByDefault
      ? Object.fromEntries(toolCalls.map((tc) => [tc.callId, true]))
      : {},
  );
  const [openChildIds, setOpenChildIds] = useState<Record<string, boolean>>(() =>
    spawnedChildrenConfig.expandByDefault
      ? Object.fromEntries(spawnedChildren.map((ch) => [ch.childId, true]))
      : {},
  );
  const [openChildCallIds, setOpenChildCallIds] = useState<Record<string, boolean>>({});
  const [openReasoningIds, setOpenReasoningIds] = useState<Record<string, boolean>>({});

  useEffect(() => {
    if (toolCallsConfig.expandByDefault && toolCalls.length) {
      setOpenToolIds((prev) => {
        const next = { ...prev };
        for (const tc of toolCalls) {
          if (!(tc.callId in next)) next[tc.callId] = true;
        }
        return next;
      });
    }
  }, [toolCallsConfig.expandByDefault, toolCalls]);

  useEffect(() => {
    if (spawnedChildrenConfig.expandByDefault && spawnedChildren.length) {
      setOpenChildIds((prev) => {
        const next = { ...prev };
        for (const ch of spawnedChildren) {
          if (!(ch.childId in next)) next[ch.childId] = true;
        }
        return next;
      });
    }
  }, [spawnedChildrenConfig.expandByDefault, spawnedChildren]);

  const showChildren = spawnedChildrenConfig.visible && spawnedChildren.length > 0;
  // When Spawned Children cards are visible, child-owned calls live cleanly inside their clickable
  // Child Card drawer instead of duplicating underneath as redundant top-level pills.
  const visibleToolCalls = showChildren
    ? toolCalls.filter((tc) => !tc.child)
    : toolCalls;
  const showTools = toolCallsConfig.visible && visibleToolCalls.length > 0;

  if (!showChildren && !showTools) return null;

  const toggleTool = (id: string) =>
    setOpenToolIds((prev) => ({ ...prev, [id]: !prev[id] }));

  const toggleChild = (id: string) =>
    setOpenChildIds((prev) => ({ ...prev, [id]: !prev[id] }));

  const toggleChildCall = (id: string) =>
    setOpenChildCallIds((prev) => ({ ...prev, [id]: !prev[id] }));

  const toggleReasoning = (id: string) =>
    setOpenReasoningIds((prev) => ({ ...prev, [id]: !prev[id] }));

  return (
    <div className="turn-activity" aria-label="Atividade ao vivo do turno">
      {showChildren && (
        <section className="obs-children-group" aria-label="Filhos paralelos (Meeseeks)">
          <p className="obs-kicker">
            <TuneIcon size={12} />
            <span>
              Filhos ativos ({spawnedChildren.length})
            </span>
          </p>
          <div className="obs-children-grid">
            {spawnedChildren.map((child) => {
              const expanded = Boolean(openChildIds[child.childId]);
              const kindLabel = CHILD_KIND_LABELS[child.kind] ?? child.kind;
              const doneSteps = child.calls.filter((c) => c.status !== 'running').length;
              const fullPrompt = child.taskPrompt || child.taskPreview;
              const liveText = (child.transcript || '').trim() || (child.summary || '').trim();
              const reasoningText = (child.reasoning || '').trim();
              const reasoningOpen = Boolean(openReasoningIds[child.childId]);
              const durText = formatDuration(child.durationMs);
              const metaSummary =
                child.status === 'working'
                  ? child.calls.length > 0
                    ? `Em ação · ${doneSteps}/${child.calls.length}`
                    : 'Em ação…'
                  : [
                      child.calls.length > 0 ? `${doneSteps}/${child.calls.length} ações` : 'Concluído',
                      durText,
                    ]
                      .filter(Boolean)
                      .join(' · ');

              return (
                <div
                  key={child.childId}
                  className={`obs-child-card is-${child.status}`}
                  data-expanded={expanded ? '' : undefined}
                >
                  <button
                    type="button"
                    className="obs-child-trigger"
                    aria-expanded={expanded}
                    onClick={() => toggleChild(child.childId)}
                  >
                    <span className={`obs-status-dot is-${child.status}`} aria-hidden="true">
                      {child.status === 'done' ? <TickIcon size={10} /> : null}
                    </span>
                    <span className="obs-child-main">
                      <span className="obs-child-title-row">
                        <strong>{child.label}</strong>
                        <span className="obs-kind-badge">{kindLabel}</span>
                        {child.slot && (
                          <span className="obs-slot-badge">{child.slot}</span>
                        )}
                      </span>
                      {child.taskPreview && (
                        <span className="obs-child-task">{child.taskPreview}</span>
                      )}
                    </span>
                    <span className="obs-child-meta">{metaSummary}</span>
                  </button>

                  {expanded && (
                    <div
                      className="obs-child-drawer obs-session-drawer"
                      aria-label={`Sessão de ${child.label}`}
                    >
                      <div className="obs-session-bar">
                        <span className={`obs-session-status is-${child.status}`}>
                          {child.status === 'working'
                            ? 'Executando ao vivo'
                            : child.status === 'done'
                              ? 'Concluído'
                              : child.statusDetail || 'Falhou'}
                        </span>
                        {child.slot && (
                          <span className="obs-session-chip">
                            Slot: <code>{child.slot}</code>
                          </span>
                        )}
                        {durText && (
                          <span className="obs-session-chip">{durText}</span>
                        )}
                        <span className="obs-session-chip">
                          {child.calls.length} {child.calls.length === 1 ? 'ferramenta' : 'ferramentas'}
                        </span>
                      </div>

                      {fullPrompt && (
                        <div className="obs-session-section">
                          <span className="obs-detail-key">Tarefa / Prompt</span>
                          <p className="obs-session-prompt">{fullPrompt}</p>
                        </div>
                      )}

                      {reasoningText && (
                        <div className="obs-session-section">
                          <button
                            type="button"
                            className="obs-reasoning-toggle"
                            aria-expanded={reasoningOpen}
                            onClick={() => toggleReasoning(child.childId)}
                          >
                            <span className="obs-detail-key">Raciocínio do subagente</span>
                            <span className="obs-call-dur">
                              {reasoningOpen ? 'Ocultar' : 'Mostrar'}
                            </span>
                          </button>
                          {reasoningOpen && (
                            <pre className="obs-code-preview obs-session-reasoning">{reasoningText}</pre>
                          )}
                        </div>
                      )}

                      {liveText && (
                        <div className="obs-session-section">
                          <span className="obs-detail-key">
                            {child.status === 'working' ? 'Sessão ao vivo' : 'Resposta da sessão'}
                          </span>
                          <pre className="obs-session-prose">{liveText}</pre>
                        </div>
                      )}

                      {spawnedChildrenConfig.showChildTools && child.calls.length > 0 && (
                        <div className="obs-session-section">
                          <span className="obs-detail-key">
                            Ferramentas executadas ({child.calls.length})
                          </span>
                          <ul className="obs-child-calls">
                            {child.calls.map((c) => {
                              const callKey = `${child.childId}::${c.callId}`;
                              const callOpen =
                                callKey in openChildCallIds
                                  ? Boolean(openChildCallIds[callKey])
                                  : toolCallsConfig.expandByDefault || child.calls.length === 1;
                              return (
                                <li key={c.callId} className={`obs-child-call is-${c.status}`}>
                                  <button
                                    type="button"
                                    className="obs-child-call-btn"
                                    aria-expanded={callOpen}
                                    onClick={() => toggleChildCall(callKey)}
                                  >
                                    <span
                                      className={`obs-status-dot is-${c.status === 'running' ? 'working' : c.status}`}
                                      aria-hidden="true"
                                    >
                                      {c.status === 'done' ? <TickIcon size={9} /> : null}
                                    </span>
                                    <code>{c.tool}</code>
                                    <span className="obs-call-dur">
                                      {c.status === 'running'
                                        ? 'executando…'
                                        : `${c.status === 'done' ? 'ok' : 'erro'}${c.durationMs !== undefined ? ` · ${formatDuration(c.durationMs)}` : ''}`}
                                    </span>
                                  </button>
                                  {callOpen && (
                                    <div className="obs-child-call-body">
                                      {c.argsPreview && (
                                        <div className="obs-drawer-block">
                                          <span className="obs-detail-key">Argumentos</span>
                                          <pre className="obs-code-preview">{c.argsPreview}</pre>
                                        </div>
                                      )}
                                      {c.outputPreview && (
                                        <div className="obs-drawer-block">
                                          <span className="obs-detail-key">Resultado</span>
                                          <pre className="obs-code-preview is-output">{c.outputPreview}</pre>
                                        </div>
                                      )}
                                      {!c.argsPreview && !c.outputPreview && (
                                        <p className="obs-empty-note">
                                          Sem detalhes adicionais para esta chamada.
                                        </p>
                                      )}
                                    </div>
                                  )}
                                </li>
                              );
                            })}
                          </ul>
                        </div>
                      )}
                    </div>
                  )}
                </div>
              );
            })}
          </div>
        </section>
      )}

      {showTools && (
        <section className="obs-tools-group" aria-label="Chamadas de ferramentas">
          <div className="obs-tool-pills">
            {visibleToolCalls.map((tc) => {
              const expanded = Boolean(openToolIds[tc.callId]);
              return (
                <div
                  key={tc.callId}
                  className={`obs-tool-item is-${tc.status}`}
                  data-expanded={expanded ? '' : undefined}
                >
                  <button
                    type="button"
                    className="obs-tool-pill"
                    aria-expanded={expanded}
                    onClick={() => toggleTool(tc.callId)}
                  >
                    <span className={`obs-status-dot is-${tc.status === 'running' ? 'working' : tc.status}`} aria-hidden="true">
                      {tc.status === 'done' ? <TickIcon size={10} /> : null}
                    </span>
                    <code className="obs-tool-name">{tc.tool}</code>
                    <span className="obs-tool-dur">
                      {tc.status === 'running'
                        ? 'executando…'
                        : formatDuration(tc.durationMs) || (tc.status === 'error' ? 'falhou' : 'ok')}
                    </span>
                  </button>

                  {expanded && (
                    <div className="obs-tool-drawer">
                      {toolCallsConfig.showArgs && tc.argsPreview && (
                        <div className="obs-drawer-block">
                          <span className="obs-detail-key">Argumentos</span>
                          <pre className="obs-code-preview">{tc.argsPreview}</pre>
                        </div>
                      )}
                      {toolCallsConfig.showOutput && tc.outputPreview && (
                        <div className="obs-drawer-block">
                          <span className="obs-detail-key">Resultado</span>
                          <pre className="obs-code-preview is-output">{tc.outputPreview}</pre>
                        </div>
                      )}
                      {!tc.argsPreview && !tc.outputPreview && (
                        <p className="obs-empty-note">Sem detalhes adicionais para esta chamada.</p>
                      )}
                    </div>
                  )}
                </div>
              );
            })}
          </div>
        </section>
      )}
    </div>
  );
}
