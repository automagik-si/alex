import { useEffect, useId, useState } from 'react';
import type { ExtractProgressEvent, ExtractSummaryEvent } from '../lib/extract';
import { TickIcon } from './icons';

export interface ExtractProgressCardProps {
  jobId: string;
  label: string | null;
  progress: ExtractProgressEvent;
  summary: ExtractSummaryEvent | null;
  collapsed: boolean;
}

const fmtInt = (n: number): string => n.toLocaleString('pt-BR');

const fmtRate = (r: number): string =>
  r >= 100 ? `${Math.round(r).toLocaleString('pt-BR')} / seg` : `${r.toFixed(1)} / seg`;

const fmtEta = (sec: number | null): string => {
  if (sec === null || !Number.isFinite(sec)) return 'estimando';
  const s = Math.max(0, Math.round(sec));
  if (s < 60) return `~${s}s restantes`;
  const m = Math.floor(s / 60);
  const rem = s % 60;
  if (m < 60) return `~${m}m ${rem.toString().padStart(2, '0')}s restantes`;
  const h = Math.floor(m / 60);
  return `~${h}h ${(m % 60).toString().padStart(2, '0')}m restantes`;
};

function tierLabel(tier: ExtractProgressEvent['tier']): string {
  return tier === 'tier_a_replica_or_snapshot'
    ? 'De cópia de segurança'
    : 'Leitura leve direto da origem';
}

function cardState(status: ExtractProgressEvent['status']): 'running' | 'paused' | 'done' | 'error' {
  if (status === 'COMPLETED') return 'done';
  if (status === 'FAILED') return 'error';
  if (status === 'THROTTLED' || status === 'PAUSED_PROTECTING_VM') return 'paused';
  return 'running';
}

function statusBadge(p: ExtractProgressEvent): string {
  const pct =
    p.rowsTotalEst && p.rowsTotalEst > 0
      ? Math.min(100, Math.round((p.rowsStreamed / p.rowsTotalEst) * 100))
      : null;
  switch (p.status) {
    case 'COMPLETED':
      return 'Concluído · privado';
    case 'FAILED':
      return 'Interrompido com segurança';
    case 'PAUSED_PROTECTING_VM':
      return 'Poupando servidor';
    case 'THROTTLED':
      return pct !== null ? `Ritmo suave · ${pct}%` : 'Ritmo suave';
    case 'GREEN':
    default:
      return pct !== null ? `Lendo · ${pct}%` : `Lendo · ${fmtInt(p.rowsStreamed)}`;
  }
}

export function formatExtractSpokenStatus(
  progress: ExtractProgressEvent,
  summary: ExtractSummaryEvent | null,
): string {
  if (summary) {
    return formatExtractSummaryHeadline(summary);
  }
  switch (progress.status) {
    case 'COMPLETED':
      return 'Tudo pronto — concluí a leitura com segurança e salvei uma amostra limpa e privada pronta para estudo.';
    case 'FAILED':
      return 'Interrompido com segurança antes de salvar qualquer dado pessoal.';
    case 'THROTTLED':
    case 'PAUSED_PROTECTING_VM':
      return 'Reduzindo o ritmo por um instante para deixar seu servidor respirar com folga.';
    case 'GREEN':
    default:
      return progress.tier === 'tier_a_replica_or_snapshot'
        ? 'Lendo uma cópia tranquila das suas conversas — removendo dados pessoais em memória para que nada privado seja salvo.'
        : 'Lendo suas conversas com cuidado para manter o sistema ágil — removendo dados pessoais em memória antes de salvar.';
  }
}

export function formatExtractSummaryHeadline(s: ExtractSummaryEvent): string {
  const conv = `${fmtInt(s.conversations_found)} conversa${s.conversations_found === 1 ? '' : 's'}`;
  const people = `${fmtInt(s.unique_leads)} pessoa${s.unique_leads === 1 ? '' : 's'}`;
  if (s.closed_deals > 0) {
    const deals = `${fmtInt(s.closed_deals)} atendimento${s.closed_deals === 1 ? '' : 's'} concluído${s.closed_deals === 1 ? '' : 's'}`;
    return `Tudo pronto — analisei ${conv} de ${people}, incluindo ${deals}, e salvei uma amostra limpa e privada pronta para estudo.`;
  }
  return `Tudo pronto — analisei ${conv} de ${people} e salvei uma amostra limpa e privada pronta para estudo.`;
}

export function ExtractProgressCardView(props: ExtractProgressCardProps) {
  const { jobId, label, progress, summary, collapsed } = props;
  const bodyId = useId();
  const [open, setOpen] = useState(!collapsed);
  const [showJson, setShowJson] = useState(false);

  useEffect(() => {
    setOpen(!collapsed);
  }, [collapsed]);

  const visualState = cardState(progress.status);
  const active = visualState === 'running' || visualState === 'paused';
  const expanded = active || open;

  const pct =
    progress.status === 'COMPLETED'
      ? 100
      : progress.rowsTotalEst && progress.rowsTotalEst > 0
        ? Math.min(100, (progress.rowsStreamed / progress.rowsTotalEst) * 100)
        : null;

  const comfortTone =
    progress.status === 'PAUSED_PROTECTING_VM' || progress.headroomPct < 20
      ? 'is-warn'
      : progress.headroomPct >= 75
        ? 'is-ok'
        : '';

  const privacyTone = progress.canaryBlocked > 0 ? 'is-warn' : 'is-ok';

  return (
    <section
      className="tc xp"
      data-status={visualState === 'paused' ? 'running' : visualState}
      data-extract-status={progress.status}
      data-open={expanded ? '' : undefined}
      aria-label={`Lendo conversas ${jobId}`}
      aria-busy={active || undefined}
    >
      <header className="tc-head">
        <span className="tc-icon" aria-hidden="true">
          {visualState === 'done' ? (
            <TickIcon />
          ) : visualState === 'error' ? (
            <span className="xp-err-mark">!</span>
          ) : visualState === 'paused' ? (
            <i className="xp-pause-dot" />
          ) : (
            <i className="tc-orb" />
          )}
        </span>
        <code className="tc-tool">task.extract</code>
        {label && <span className="ex-host">{label}</span>}
        <span className="ex-ro">{tierLabel(progress.tier)}</span>
        <span className="tc-badge" role="status">{statusBadge(progress)}</span>
        {!active && (
          <button
            type="button"
            className="link tc-toggle"
            aria-expanded={expanded}
            aria-controls={bodyId}
            onClick={() => setOpen((v) => !v)}
          >
            {expanded ? 'Recolher' : 'Expandir'}
          </button>
        )}
      </header>

      <div className={expanded ? 'fold' : 'fold is-closed'} id={bodyId} inert={!expanded}>
        <div className="fold-in">
          <div className="xp-body">
            <div
              className={pct === null && active ? 'xp-rail is-indeterminate' : 'xp-rail'}
              role="progressbar"
              aria-valuemin={0}
              aria-valuemax={100}
              aria-valuenow={pct !== null ? Math.round(pct) : undefined}
              aria-label="Progresso da leitura de conversas"
            >
              <div
                className="xp-fill"
                style={pct !== null ? { width: `${Math.max(pct > 0 ? 2 : 0, pct).toFixed(2)}%` } : undefined}
              />
            </div>

            <dl className="xp-grid" aria-label="Detalhes do progresso">
              <div className="xp-cell">
                <dt>Lidas até agora</dt>
                <dd>
                  <b>{fmtInt(progress.rowsStreamed)}</b>
                  {progress.rowsTotalEst !== null && <span> / {fmtInt(progress.rowsTotalEst)}</span>}
                </dd>
              </div>
              <div className="xp-cell">
                <dt>Salvas limpas</dt>
                <dd><b>{fmtInt(progress.cleanWritten)}</b></dd>
              </div>
              <div className="xp-cell">
                <dt>Dados protegidos</dt>
                <dd><b>{fmtInt(progress.piiMasked)}</b></dd>
              </div>
              <div className={`xp-cell ${privacyTone}`}>
                <dt>Verificação de privacidade</dt>
                <dd>
                  <b>{progress.canaryBlocked === 0 ? 'Tudo limpo' : `${fmtInt(progress.canaryBlocked)} retido(s)`}</b>
                </dd>
              </div>
              <div className={`xp-cell ${comfortTone}`}>
                <dt>Folga do servidor</dt>
                <dd>
                  <b>{Math.round(progress.headroomPct)}% livre</b>
                </dd>
              </div>
              <div className="xp-cell">
                <dt>Ritmo</dt>
                <dd>
                  <b>{progress.status === 'COMPLETED' ? 'Concluído' : fmtRate(progress.rateRowsPerSec)}</b>
                  {progress.status !== 'COMPLETED' && <span> · {fmtEta(progress.etaSec)}</span>}
                </dd>
              </div>
            </dl>

            {summary && (
              <div className="xp-summary">
                <p className="xp-sum-kicker">Amostra limpa e privada pronta</p>
                <dl className="xp-counters" aria-label="Contadores do resumo">
                  <div>
                    <dt>Conversas</dt>
                    <dd>{fmtInt(summary.conversations_found)}</dd>
                  </div>
                  <div>
                    <dt>Pessoas</dt>
                    <dd>{fmtInt(summary.unique_leads)}</dd>
                  </div>
                  <div>
                    <dt>Concluídas</dt>
                    <dd>{fmtInt(summary.closed_deals)}</dd>
                  </div>
                  <div>
                    <dt>Salvas limpas</dt>
                    <dd>{fmtInt(summary.clean_written)}</dd>
                  </div>
                  <div>
                    <dt>Mascarados</dt>
                    <dd>{fmtInt(summary.pii_masked)}</dd>
                  </div>
                  <div>
                    <dt>Retidos</dt>
                    <dd>{fmtInt(summary.canary_blocked)}</dd>
                  </div>
                </dl>
              </div>
            )}

            <footer className="ex-foot">
              <span className="ex-meta">
                Nada pessoal gravado em disco · retoma de onde parou
              </span>
              <span className="ex-acts">
                <button
                  type="button"
                  className="link"
                  aria-expanded={showJson}
                  onClick={() => setShowJson((v) => !v)}
                >
                  {showJson ? 'Ocultar detalhes' : 'Detalhes técnicos'}
                </button>
              </span>
            </footer>

            {showJson && (
              <pre className="tc-json" tabIndex={0}>
                {JSON.stringify(summary ? { progress, summary } : { progress }, null, 2)}
              </pre>
            )}
          </div>
        </div>
      </div>
    </section>
  );
}
