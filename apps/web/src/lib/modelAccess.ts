// The personal session may be healthy while inference is unconfigured.
// Keep these notices out of assistant history, including old local fallbacks.
export function missingModelAccess(status: number, error: unknown): boolean {
  if (status !== 503) return false;
  if (typeof error === 'string') return error === 'unauthenticated';
  if (!error || typeof error !== 'object') return false;
  const e = error as { code?: unknown; message?: unknown };
  return (e.code ?? e.message) === 'unauthenticated';
}

export function modelNotice(turn: { meta?: string[]; modelAccessMissing?: boolean }): boolean {
  return turn.modelAccessMissing === true ||
    (turn.meta?.[0] === 'Orientação local' && turn.meta?.[1] === 'unauthenticated');
}

export const accessMessage = 'O Alex está conectado, mas falta autorizar o uso do modelo.';

type MeteredTurn = {
  role: string;
  telemetry?: { promptTokens: number | null; completionTokens: number; estimated: boolean };
};

export function measuredUsage(turns: readonly MeteredTurn[]) {
  let input = 0, output = 0, replies = 0;
  for (const { role, telemetry: t } of turns) {
    if (role !== 'alex' || !t || t.estimated !== false || t.promptTokens === null ||
        !Number.isSafeInteger(t.promptTokens) || t.promptTokens < 0 ||
        !Number.isSafeInteger(t.completionTokens) || t.completionTokens < 0) continue;
    input += t.promptTokens;
    output += t.completionTokens;
    replies++;
  }
  return { input, output, replies };
}
