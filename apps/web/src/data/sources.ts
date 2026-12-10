import type { MarkId } from '../components/Mark';

export type SourceId = 'omni' | 'agno' | 'postgres' | 'nats' | 'ssh' | 'github' | 'langwatch' | 'linear';

export interface SourceFieldSpec {
  key: string;
  label: string;
  placeholder: string;
  secret: boolean;
  optional?: boolean;
}

export interface Source {
  id: SourceId;
  name: string;
  short?: string;
  mark: MarkId;
  blurb: string;
  hint?: string;
  kind: 'fields' | 'github' | 'ssh';
  fields: SourceFieldSpec[];
  destHost?: string;
  defaultHost?: string;
}

const url = (key: string, label: string, placeholder: string, optional = false): SourceFieldSpec => ({ key, label, placeholder, secret: false, optional });
const secret = (key: string, label: string, placeholder: string, optional = false): SourceFieldSpec => ({ key, label, placeholder, secret: true, optional });

export const SOURCES: Record<SourceId, Source> = {
  ssh: {
    id: 'ssh', name: 'SSH', mark: 'ssh', kind: 'ssh',
    blurb: 'Um comando — deixa o Alex descobrir o restante automaticamente',
    fields: [],
  },
  omni: {
    id: 'omni', name: 'Omni', mark: 'omni', kind: 'fields',
    blurb: 'WhatsApp, canais e conversas de clientes',
    hint: 'Apenas lê conversas. Nunca envia mensagens.',
    fields: [url('base_url', 'URL', 'https://omni.example.com'), secret('api_key', 'Chave de API', 'Chave da API Omni')],
  },
  agno: {
    id: 'agno', name: 'Agno', mark: 'agno', kind: 'fields',
    blurb: 'Definições de agentes, instruções e esquemas de ferramentas',
    hint: 'Lê agentes, instruções e ferramentas.',
    fields: [url('base_url', 'URL', 'https://agno.example.com'), secret('api_key', 'Chave de API', 'Chave da API AgentOS', true)],
  },
  postgres: {
    id: 'postgres', name: 'Postgres', mark: 'db', kind: 'fields',
    blurb: 'Sessões, transcrições e memória (somente leitura)',
    hint: 'Um usuário somente leitura já basta.',
    fields: [secret('readonly_dsn', 'Conexão somente leitura', 'postgres://readonly:***@host:5432/db')],
  },
  nats: {
    id: 'nats', name: 'NATS', mark: 'bus', kind: 'fields',
    blurb: 'Barramento de eventos JetStream e leitura de tráfego',
    hint: 'Escuta o barramento. Nunca publica.',
    fields: [url('url', 'URL do servidor', 'nats://host:4222'), secret('token', 'Token', 'Token NATS', true)],
  },
  github: {
    id: 'github', name: 'GitHub', mark: 'github', kind: 'github',
    blurb: 'Repositórios, regras e origem do fluxo',
    fields: [],
  },
  langwatch: {
    id: 'langwatch', name: 'LangWatch', mark: 'langwatch', kind: 'fields',
    blurb: 'Rastros, avaliações e telemetria das conversas',
    hint: 'Lê rastros e avaliações.',
    fields: [secret('api_key', 'Chave de API', 'Chave da API LangWatch'), url('endpoint_url', 'URL personalizada', 'https://app.langwatch.ai', true)],
    defaultHost: 'app.langwatch.ai',
  },
  linear: {
    id: 'linear', name: 'Linear', mark: 'linear', kind: 'fields',
    blurb: 'Demandas, ciclos e entregas da equipe',
    hint: 'Lê demandas e ciclos.',
    fields: [secret('api_key', 'Chave de API', 'lin_api_…')],
    destHost: 'api.linear.app',
  },
};

export const SOURCE_IDS = Object.keys(SOURCES) as [SourceId, ...SourceId[]];

export const asSourceId = (name: string): SourceId | null => ((SOURCE_IDS as string[]).includes(name) ? (name as SourceId) : null);

const KHAL: SourceId[] = ['ssh', 'omni', 'agno', 'postgres', 'nats', 'github', 'langwatch'];
const AGNO: SourceId[] = ['ssh', 'agno', 'postgres', 'github', 'langwatch', 'omni', 'nats'];
const CODE: SourceId[] = ['ssh', 'github', 'postgres', 'langwatch', 'linear', 'nats'];

export function sourcesFor(origin: string): SourceId[] {
  if (origin === 'khal') return KHAL;
  if (origin === 'agno') return AGNO;
  return CODE;
}

const ORIGIN_NAMES: Record<string, string> = {
  khal: 'KHAL',
  agno: 'Agno',
  github: 'GitHub',
  local: 'Repositório local',
  cli: 'Alex CLI',
  device: 'Este dispositivo',
};
export const originName = (origin: string): string => ORIGIN_NAMES[origin] ?? origin;

export function connectOpener(origin: string): string {
  const ask = 'Quais destes pontos você gostaria de conectar? Vou ajustar meus próprios módulos conforme a sua escolha.';
  switch (origin) {
    case 'khal': return `KHAL — Omni na frente, Agno atrás. ${ask}`;
    case 'agno': return `Agno — vou ler os agentes e onde a memória deles vive. ${ask}`;
    case 'github': return `GitHub — código primeiro, depois tudo o que roda ao lado dele. ${ask}`;
    default: return `Trabalhando ao seu lado nesta máquina. ${ask}`;
  }
}

/** "A", "A e B", "A, B e C". */
export function listPhrase(items: string[], and = 'e'): string {
  if (items.length <= 1) return items.join('');
  return `${items.slice(0, -1).join(', ')} ${and} ${items[items.length - 1]}`;
}

export function hostOf(raw: string): string | null {
  let s = raw.trim();
  if (!s) return null;
  if (!/^[a-z][a-z0-9+.-]*:\/\//i.test(s)) s = `ssh://${s}`;
  try {
    const host = new URL(s).hostname.toLowerCase().replace(/^\[|\]$/g, '');
    return /^[a-z0-9](?:[a-z0-9.-]{0,251}[a-z0-9])?$/.test(host) ? host : null;
  } catch {
    return null;
  }
}
