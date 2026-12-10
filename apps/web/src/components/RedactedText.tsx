import { tokenizeRedactions } from '../lib/redaction';

function PrivacyLockIcon() {
  return (
    <svg className="ds-redact-ico" viewBox="0 0 14 14" aria-hidden="true">
      <rect x="3" y="6.3" width="8" height="5.5" rx="1.4" />
      <path d="M4.8 6.3V4.7a2.2 2.2 0 0 1 4.4 0v1.6" />
    </svg>
  );
}

function ToolChipIcon() {
  return (
    <svg className="ds-redact-ico" viewBox="0 0 14 14" aria-hidden="true">
      <circle cx="7" cy="7" r="4.3" />
      <path d="M7 4.7v2.5l1.6 1" />
    </svg>
  );
}

/**
 * Render scrubbed privacy markers (`privacy`) and grounded tool-sourced values (`tool_value`)
 * as two visually distinct inline chips in Brazilian Portuguese (`pt-BR`).
 */
export function RedactedText({ text }: { text: string }) {
  const tokens = tokenizeRedactions(text);
  if (tokens.length === 0) return null;

  return (
    <>
      {tokens.map((tok, idx) => {
        if (tok.kind === 'text') {
          return <span key={idx}>{tok.text}</span>;
        }
        if (tok.category === 'tool_value') {
          return (
            <span key={idx} className="ds-redact is-tool" title="Valor vindo de ferramenta">
              <ToolChipIcon />
              <span>{tok.label}</span>
            </span>
          );
        }
        return (
          <span key={idx} className="ds-redact is-pii" title="Dado pessoal protegido">
            <PrivacyLockIcon />
            <span>{tok.label}</span>
          </span>
        );
      })}
    </>
  );
}
