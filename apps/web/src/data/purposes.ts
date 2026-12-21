import type { MarkId } from '../components/Mark';

export type PurposeId = 'coding' | 'cx' | 'coworker' | 'assistant' | 'trainer';

export interface Origin {
  id: string;
  name: string;
  mark: MarkId;
}

export interface Purpose {
  id: PurposeId;
  label: string;
  whisper: string;
  act: { numeral: string; title: string };
  thinking: string;
  intro: string;
  origins: Origin[];
  soon: { name: string; mark: MarkId }[];
}

export const PURPOSES: Purpose[] = [
  {
    id: 'coding',
    label: 'Código',
    whisper: 'Transformo nós em linhas limpas.',
    act: { numeral: 'I', title: 'Origem' },
    thinking: 'Abrindo a oficina',
    intro: 'Código — vou trabalhar no seu repositório a partir do meu próprio motor e aprender como esta base gosta de evoluir. Por onde devo começar?',
    origins: [
      { id: 'github', name: 'GitHub', mark: 'github' },
      { id: 'local', name: 'Repositório local', mark: 'local' },
      { id: 'cli', name: 'Alex CLI', mark: 'cli' },
    ],
    soon: [
      { name: 'IDE', mark: 'ide' },
      { name: 'CI', mark: 'ci' },
      { name: 'Demandas', mark: 'issues' },
      { name: 'Revisões', mark: 'reviews' },
    ],
  },
  {
    id: 'cx',
    label: 'Atendimento (CX)',
    whisper: 'Cada pessoa ouvida como se fosse a única.',
    act: { numeral: 'I', title: 'Motor' },
    thinking: 'Preparando a caixa de proteção',
    intro: 'Atendimento (CX) — vou manter cada atendimento em uma caixa isolada e me aprimorar com o tráfego real. Onde o seu agente vive hoje?',
    origins: [
      { id: 'khal', name: 'KHAL', mark: 'khal' },
      { id: 'agno', name: 'Agno', mark: 'agno' },
      { id: 'github', name: 'GitHub', mark: 'github' },
    ],
    soon: [
      { name: 'LangChain', mark: 'langchain' },
      { name: 'Sierra', mark: 'sierra' },
      { name: 'Decagon', mark: 'decagon' },
      { name: 'Giga', mark: 'giga' },
      { name: 'Wonderful', mark: 'wonderful' },
      { name: 'PolyAI', mark: 'polyai' },
    ],
  },
  {
    id: 'coworker',
    label: 'Colega de equipe',
    whisper: 'Puxo uma cadeira ao lado da sua equipe.',
    act: { numeral: 'I', title: 'Espaço' },
    thinking: 'Puxando uma cadeira',
    intro: 'Colega de equipe — vou entrar no time como um par com motor próprio e aprender como o trabalho realmente anda. Onde a sua equipe trabalha hoje?',
    origins: [
      { id: 'khal', name: 'KHAL', mark: 'khal' },
      { id: 'github', name: 'GitHub', mark: 'github' },
      { id: 'agno', name: 'Agno', mark: 'agno' },
    ],
    soon: [
      { name: 'Chat', mark: 'chat' },
      { name: 'E-mail', mark: 'email' },
      { name: 'Agenda', mark: 'calendar' },
      { name: 'Documentos', mark: 'docs' },
    ],
  },
  {
    id: 'assistant',
    label: 'Assistente pessoal',
    whisper: 'Aprendo o ritmo dos seus dias.',
    act: { numeral: 'I', title: 'Presença' },
    thinking: 'Encontrando o norte',
    intro: 'Assistente pessoal — vou manter um motor dedicado só a você e acompanhar o seu dia conforme ele acontece. Onde devo encontrar você?',
    origins: [
      { id: 'khal', name: 'KHAL', mark: 'khal' },
      { id: 'cli', name: 'Alex CLI', mark: 'cli' },
      { id: 'device', name: 'Este dispositivo', mark: 'device' },
    ],
    soon: [
      { name: 'Agenda', mark: 'calendar' },
      { name: 'E-mail', mark: 'email' },
      { name: 'Voz', mark: 'voice' },
      { name: 'Documentos', mark: 'docs' },
    ],
  },
  {
    id: 'trainer',
    label: 'Trainer',
    whisper: 'Treino plugins e modelos com benchmarks calibrados e trajetórias verificadas.',
    act: { numeral: 'I', title: 'Trainer' },
    thinking: 'Preparando a sala de treino',
    intro: 'Trainer — vou conduzir ciclos de treino de plugins e modelos com trajetórias verificadas, calibração de benchmarks e economia Wh/token para destilação. Escolha abaixo o plugin alvo e o modo do ciclo.',
    origins: [
      { id: 'hands', name: 'Hands', mark: 'device' },
      { id: 'voice', name: 'Voice', mark: 'voice' },
      { id: 'dataguard', name: 'DataGuard', mark: 'ci' },
    ],
    soon: [
      { name: 'Action Decision Models', mark: 'ide' },
      { name: 'Routing Heads', mark: 'cli' },
      { name: 'LoRAs', mark: 'reviews' },
    ],
  },
];

export const PURPOSE_IDS = PURPOSES.map((p) => p.id) as [PurposeId, ...PurposeId[]];

export const getPurpose = (id: string): Purpose | undefined => PURPOSES.find((p) => p.id === id);

export const WIRED_PURPOSES: readonly PurposeId[] = ['cx', 'coding', 'trainer'];
export const isWired = (id: PurposeId | null): boolean => id !== null && WIRED_PURPOSES.includes(id);

export interface StepHint { numeral: string; title: string; status: string; note: string | null; cta: string | null }

export const STEP_III: StepHint = {
  numeral: 'III',
  title: 'Observação e Guardião',
  status: 'Pronto a seguir',
  note: 'Vou observar o trabalho real sem interferir e proteger tudo o que aprender.',
  cta: null,
};
