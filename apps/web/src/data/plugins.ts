import type { PurposeId } from './purposes';
import { listPhrase, SOURCES, type SourceId } from './sources';

export type PluginId = 'alex-vault' | 'alex-dataguard' | 'alex-tools-js' | 'alex-mcp' | 'alex-sandbox' | 'alex-guard';

export interface PluginPlan {
  plugins: PluginId[];
  reasons: Record<string, string>;
}

const HTTP_SOURCES: SourceId[] = ['omni', 'agno', 'langwatch', 'linear'];
const MCP_SOURCES: SourceId[] = ['postgres', 'nats', 'ssh', 'github'];

const names = (ids: SourceId[]) => listPhrase(ids.map((id) => SOURCES[id].name), 'e');

/** Passo 1: habilita apenas a ponte SSH somente leitura ao explorar um servidor pela primeira vez. */
export function planSshBootstrapPlugins(): PluginPlan {
  return {
    plugins: ['alex-mcp'],
    reasons: {
      'alex-mcp': 'Ponte SSH somente leitura e descoberta de topologia do servidor',
    },
  };
}

/** Passo 4: habilita Alex Vault, DataGuard e conectores somente após a seleção dos serviços. */
export function planSealPlugins(origin: string, purpose: PurposeId | null, selectedIds: SourceId[]): PluginPlan {
  const plugins: PluginId[] = [];
  const reasons: Record<string, string> = {};
  const add = (id: PluginId, reason: string) => { plugins.push(id); reasons[id] = reason; };

  add('alex-vault', 'Cofre pós-quântico de credenciais (alex-pqc-v1 · ML-KEM-1024 + X25519 + ML-DSA-87)');
  add('alex-dataguard', 'Proteção de dados pessoais e guardião progressivo');

  const http = HTTP_SOURCES.filter((id) => selectedIds.includes(id));
  if (http.length) add('alex-tools-js', `Conectores HTTP somente leitura em sandbox QuickJS-NG para ${names(http)}`);

  const mcp = MCP_SOURCES.filter((id) => selectedIds.includes(id) && id !== 'ssh');
  if (mcp.length) add('alex-mcp', `Ponte MCP somente leitura para ${names(mcp)}`);

  if (purpose === 'cx' || origin === 'khal') {
    add('alex-sandbox', 'Caixa isolada para leitura segura do tráfego de atendimento');
    add('alex-guard', 'Habilidade de proteção conversacional (skills/alex-guard)');
  }

  return { plugins, reasons };
}

export function planPluginsForSelection(origin: string, purpose: PurposeId | null, selectedIds: SourceId[]): PluginPlan {
  const plugins: PluginId[] = [];
  const reasons: Record<string, string> = {};
  const add = (id: PluginId, reason: string) => { plugins.push(id); reasons[id] = reason; };

  add('alex-vault', 'Selar credenciais neste dispositivo');
  add('alex-dataguard', 'Proteger dados pessoais e aplicar guardas progressivas');

  const http = HTTP_SOURCES.filter((id) => selectedIds.includes(id));
  if (http.length) add('alex-tools-js', `Conectores HTTP somente leitura em sandbox QuickJS-NG para ${names(http)}`);

  const mcp = MCP_SOURCES.filter((id) => selectedIds.includes(id));
  if (mcp.length) add('alex-mcp', `Ponte MCP somente leitura para ${names(mcp)}`);

  if (purpose === 'cx' || origin === 'khal') {
    add('alex-sandbox', 'Caixa isolada para leitura segura do tráfego de atendimento');
    add('alex-guard', 'Habilidade de proteção conversacional (skills/alex-guard)');
  }

  return { plugins, reasons };
}
