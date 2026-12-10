/// <reference types="vite/client" />

interface ImportMetaEnv {
  /** Model id sent to POST /v1/chat/completions. Defaults to "alex". */
  readonly VITE_ALEX_MODEL?: string;
}
