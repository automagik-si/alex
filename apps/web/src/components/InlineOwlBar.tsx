import type { InlineVoiceController } from '../flow/useInlineVoice';
import { CloseIcon, MicIcon, StopIcon } from './icons';
import '../styles/voice.css';

interface InlineOwlBarProps {
  voice: InlineVoiceController;
  identityName: string;
}

/**
 * Compact single-screen inline Owl companion right above the main chat composer.
 * Shows only the live Owl presence and minimal call controls (Mute / Interrupt / End,
 * plus Stop-Work only while High Brain is running). Zero pre-call or rating walls.
 */
export function InlineOwlBar({ voice, identityName }: InlineOwlBarProps) {
  if (!voice.open) return null;

  const statusLabel =
    voice.status === 'connecting'
      ? 'Conectando voz…'
      : voice.status === 'failed'
        ? voice.error || 'Voz indisponível'
        : voice.muted
          ? 'Microfone silenciado'
          : voice.spoken
            ? 'Falando'
            : voice.brainRunning
              ? 'Pensando em segundo plano…'
              : voice.phase === 'thinking'
                ? 'Respondendo…'
                : 'Ouvindo';

  return (
    <div
      ref={voice.barRef}
      className="owl-inline-bar"
      data-phase={voice.phase}
      data-status={voice.status}
      role="region"
      aria-label={`Chamada de voz com ${identityName}`}
    >
      <div className="owl-inline-presence">
        <span className="owl-inline-avatar" aria-hidden="true">
          <span className="owl-sprite" />
        </span>
        <div className="owl-inline-copy">
          <span className="owl-inline-title">
            <strong>{identityName}</strong>
            <span className="owl-inline-dot" aria-hidden="true">·</span>
            <span className="owl-inline-status" aria-live="polite">{statusLabel}</span>
          </span>
          {voice.spoken && <p className="owl-inline-caption">{voice.spoken}</p>}
        </div>
      </div>

      <div className="owl-inline-actions">
        {voice.status === 'failed' ? (
          <button type="button" className="bt-voice-pill" onClick={voice.retry}>
            Tentar novamente
          </button>
        ) : (
          <>
            <button
              type="button"
              className="bt-voice-pill"
              aria-pressed={voice.muted}
              onClick={voice.toggleMute}
            >
              <MicIcon />
              <span>{voice.muted ? 'Ativar' : 'Silenciar'}</span>
            </button>
            {voice.spoken && (
              <button type="button" className="bt-voice-pill" onClick={voice.interrupt}>
                <StopIcon />
                <span>Interromper</span>
              </button>
            )}
            {voice.brainRunning && (
              <button type="button" className="bt-voice-pill" onClick={voice.stopBrain}>
                <StopIcon />
                <span>Parar tarefa</span>
              </button>
            )}
          </>
        )}
        <button
          type="button"
          className="bt-voice-pill owl-inline-end"
          aria-label="Encerrar chamada"
          onClick={voice.end}
        >
          <CloseIcon />
          <span>Encerrar</span>
        </button>
      </div>
    </div>
  );
}
