/** Browser dictation remains separate from the native voice call. */
interface RecognitionAlternative { transcript: string }
interface RecognitionResult { readonly isFinal: boolean; readonly length: number; [index: number]: RecognitionAlternative }
interface RecognitionEvent { readonly resultIndex: number; readonly results: { readonly length: number; [index: number]: RecognitionResult } }
interface RecognitionErrorEvent { readonly error: string }
export interface Recognizer {
  lang: string;
  continuous: boolean;
  interimResults: boolean;
  onresult: ((event: RecognitionEvent) => void) | null;
  onerror: ((event: RecognitionErrorEvent) => void) | null;
  onend: (() => void) | null;
  start: () => void;
  stop: () => void;
  abort: () => void;
}
type RecognizerCtor = new () => Recognizer;

const recognizerCtor = (): RecognizerCtor | undefined => {
  const w = window as unknown as { SpeechRecognition?: RecognizerCtor; webkitSpeechRecognition?: RecognizerCtor };
  return w.SpeechRecognition ?? w.webkitSpeechRecognition;
};

/** Browsers only hand out the microphone on HTTPS or localhost. */
export const micOrigin = (): boolean => window.isSecureContext && typeof navigator.mediaDevices?.getUserMedia === 'function';
export const canRecognize = (): boolean => micOrigin() && recognizerCtor() !== undefined;

/** Why listening is not possible here, in words a person can act on. `null` when it is. */
export function listeningBlocker(): string | null {
  if (!micOrigin()) return 'O microfone precisa de HTTPS ou localhost';
  if (!recognizerCtor()) return 'Este navegador não possui reconhecimento de voz';
  return null;
}

export interface Listening {
  stop: () => void;
  abort: () => void;
}

export interface ListenOptions {
  /** Keep listening across pauses until stopped. */
  continuous?: boolean;
  /** The words so far; `final` is true once the recognizer commits them. */
  onWords: (text: string, final: boolean) => void;
  /** Recognition ended. `problem` is set when it ended because something went wrong. */
  onEnd: (problem?: string) => void;
}

const PROBLEMS: Record<string, string> = {
  'not-allowed': 'Permissão do microfone negada',
  'service-not-allowed': 'Reconhecimento de voz bloqueado nesta origem',
  'audio-capture': 'Nenhum microfone encontrado',
  network: 'Serviço de voz inacessível',
};

/** Start one recognition session. Returns null when this browser or origin cannot listen. */
export function listen({ continuous = false, onWords, onEnd }: ListenOptions): Listening | null {
  const Ctor = recognizerCtor();
  if (!Ctor || !micOrigin()) return null;
  const rec = new Ctor();
  let problem: string | undefined;
  rec.lang = navigator.language || 'pt-BR';
  rec.continuous = continuous;
  rec.interimResults = true;
  rec.onresult = (event) => {
    for (let i = event.resultIndex; i < event.results.length; i++) {
      const result = event.results[i];
      const text = result[0]?.transcript ?? '';
      if (text) onWords(text, result.isFinal);
    }
  };
  rec.onerror = (event) => {
    // Silence and a deliberate stop are not problems.
    if (event.error !== 'no-speech' && event.error !== 'aborted') problem = PROBLEMS[event.error] ?? `Reconhecimento de voz encerrado (${event.error})`;
  };
  rec.onend = () => onEnd(problem);
  try { rec.start(); } catch { return null; }
  return { stop: () => rec.stop(), abort: () => rec.abort() };
}

/** Split off the complete sentences at the front of a streaming answer. */
export function takeSentences(text: string, from: number): { sentences: string[]; consumed: number } {
  const sentences: string[] = [];
  // A sentence ends at closing punctuation followed by space ("3.5" does not end one).
  const pattern = /[.!?…]+["’”)]*\s+/g;
  pattern.lastIndex = from;
  let consumed = from;
  while (pattern.exec(text)) {
    sentences.push(text.slice(consumed, pattern.lastIndex));
    consumed = pattern.lastIndex;
  }
  return { sentences, consumed };
}
