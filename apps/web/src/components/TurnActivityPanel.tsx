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
 */
export function TurnActivityPanel({
  toolCalls,
  spawnedChildren,
  toolCallsConfig,
  spawnedChildrenConfig,
}: TurnActivityPanelProps) {
  const [openToolIds, setOpenToolIds] = useState<Record<string, boolean>>({});
  const [openChildIds, setOpenChildIds] = useState<Record<string, boolean>>({});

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
  // Standalone tool calls not exclusively shown inside a child, or all tool calls when toolCalls visible
  const showTools = toolCallsConfig.visible && toolCalls.length > 0;

  if (!showChildren && !showTools) return null;

  const toggleTool = (id: string) =>
    setOpenToolIds((prev) => ({ ...prev, [id]: !prev[id] }));

  const toggleChild = (id: string) =>
    setOpenChildIds((prev) => ({ ...prev, [id]: !prev[id] }));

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
                      </span>
                      {child.taskPreview && (
                        <span className="obs-child-task">{child.taskPreview}</span>
                      )}
                    </span>
                    <span className="obs-child-meta">
                      {child.status === 'working'
                        ? 'Em ação…'
                        : `${doneSteps}/${child.calls.length} ações`}
                    </span>
                  </button>

                  {expanded && (
                    <div className="obs-child-drawer">
                      {child.slot && (
                        <p className="obs-detail-line">
                          <span className="obs-detail-key">Slot</span>
                          <code>{child.slot}</code>
                        </p>
                      )}
                      {spawnedChildrenConfig.showChildTools && child.calls.length > 0 && (
                        <ul className="obs-child-calls">
                          {child.calls.map((c) => (
                            <li key={c.callId} className={`obs-child-call is-${c.status}`}>
                              <div className="obs-child-call-head">
                                <code>{c.tool}</code>
                                <span className="obs-call-dur">
                                  {c.status === 'running'
                                    ? 'executando…'
                                    : `${c.status === 'done' ? 'ok' : 'erro'}${c.durationMs !== undefined ? ` · ${formatDuration(c.durationMs)}` : ''}`}
                                </span>
                              </div>
                              {c.argsPreview && (
                                <pre className="obs-code-preview">{c.argsPreview}</pre>
                              )}
                              {c.outputPreview && (
                                <pre className="obs-code-preview is-output">{c.outputPreview}</pre>
                              )}
                            </li>
                          ))}
                        </ul>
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
            {toolCalls.map((tc) => {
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
