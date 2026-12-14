import { useCallback, useEffect, useRef, useState, type RefObject } from 'react';
import { LiveVoice } from '../lib/liveVoice';
import { micOrigin } from '../lib/speech';
import type { VoicePhase } from '../components/VoiceStage';

export interface InlineVoiceBridge {
  instructions: string | null;
  level: RefObject<number>;
  recentHistory: () => Array<{ role: 'user' | 'assistant'; content: string }>;
  onUserWords: (text: string) => void;
  onMouthReply: (text: string, opts?: { ack?: boolean }) => void;
  onBrainStarted: (jobId: string, prompt: string) => void;
  onBrainTool: (jobId: string, name: string, status: 'running' | 'done' | 'error') => void;
  onBrainDelta: (jobId: string, delta: string) => void;
  onBrainDone: (jobId: string, status: string, content: string, error?: string | null) => void;
  onSettleBrains: (badge: string) => void;
}

export interface InlineVoiceController {
  open: boolean;
  status: 'idle' | 'connecting' | 'live' | 'failed';
  phase: VoicePhase;
  muted: boolean;
  spoken: string | null;
  brainRunning: boolean;
  error: string | null;
  barRef: RefObject<HTMLDivElement | null>;
  start: () => void;
  end: () => void;
  retry: () => void;
  toggleMute: () => void;
  interrupt: () => void;
  stopBrain: () => void;
}

/**
 * Single-screen live call controller for `studio.voice.v2`.
 * One click on Call immediately opens the mic and speaks through the fast
 * Mouth lane while the High Brain streams deep work directly into main chat.
 * Zero pre-call consent/mic-test/30s-buffer screens in live conversation.
 */
export function useInlineVoice(bridge: InlineVoiceBridge): InlineVoiceController {
  const [open, setOpen] = useState(false);
  const [attempt, setAttempt] = useState(0);
  const [status, setStatus] = useState<'idle' | 'connecting' | 'live' | 'failed'>('idle');
  const [muted, setMuted] = useState(false);
  const [spoken, setSpoken] = useState<string | null>(null);
  const [mouthThinking, setMouthThinking] = useState(false);
  const [brainJobId, setBrainJobId] = useState<string | null>(null);
  const brainRunning = brainJobId !== null;
  const [error, setError] = useState<string | null>(null);

  const voiceRef = useRef<LiveVoice | null>(null);
  const barRef = useRef<HTMLDivElement | null>(null);
  const latest = useRef(bridge);
  latest.current = bridge;

  useEffect(() => {
    if (!open) {
      setStatus('idle');
      setMuted(false);
      setSpoken(null);
      setMouthThinking(false);
      setBrainJobId(null);
      setError(null);
      return;
    }

    setError(null);
    setStatus('connecting');
    setMuted(false);
    setSpoken(null);
    setMouthThinking(false);
    setBrainJobId(null);

    if (!micOrigin() || !window.AudioWorkletNode) {
      setStatus('failed');
      setError('Use um navegador com microfone em localhost ou HTTPS.');
      return;
    }

    const call = new LiveVoice(
      {
        ready() {
          // One-click Call: start microphone immediately on ready — zero pre-call screen!
          void call.start(true, false);
        },
        started() {
          setStatus('live');
        },
        failure(message) {
          setStatus('failed');
          setError(message);
          setSpoken(null);
          setMouthThinking(false);
          setBrainJobId(null);
          latest.current.onSettleBrains('Chamada interrompida');
        },
        playback(text) {
          setSpoken(text);
          if (text) setMouthThinking(false);
        },
        words(text) {
          setMouthThinking(true);
          latest.current.onUserWords(text);
        },
        event() {},
        mouthReply(text, meta) {
          setMouthThinking(false);
          latest.current.onMouthReply(text, { ack: meta?.ack });
        },
        mouthSilence() {
          setMouthThinking(false);
        },
        brainStarted(jobId, prompt) {
          setBrainJobId(jobId);
          latest.current.onBrainStarted(jobId, prompt);
        },
        brainTool(jobId, name, toolStatus) {
          latest.current.onBrainTool(jobId, name, toolStatus);
        },
        brainDelta(jobId, delta) {
          latest.current.onBrainDelta(jobId, delta);
        },
        brainDone(jobId, doneStatus, content, doneError) {
          setBrainJobId((cur) => (cur === jobId ? null : cur));
          latest.current.onBrainDone(jobId, doneStatus, content, doneError);
        },
      },
      false,
      {
        mode: 'studio.voice.v2',
        instructions: latest.current.instructions,
        history: latest.current.recentHistory(),
      },
    );
    voiceRef.current = call;

    let frame = 0;
    const tick = () => {
      latest.current.level.current = call.level;
      if (barRef.current) {
        barRef.current.style.setProperty('--bt-level', String(call.level));
        barRef.current.style.setProperty(
          '--owl-frame',
          `${(Math.min(3, Math.floor(call.level * 5)) * 100) / 3}%`,
        );
      }
      frame = requestAnimationFrame(tick);
    };
    frame = requestAnimationFrame(tick);

    return () => {
      cancelAnimationFrame(frame);
      call.close();
      voiceRef.current = null;
      latest.current.level.current = 0;
      latest.current.onSettleBrains('Chamada encerrada');
    };
  }, [open, attempt]);

  useEffect(() => {
    if (open && voiceRef.current && bridge.instructions) {
      voiceRef.current.updateInstructions(bridge.instructions);
    }
  }, [open, bridge.instructions]);

  const start = useCallback(() => {
    setOpen(true);
  }, []);

  const end = useCallback(() => {
    // End closes the voice call cleanly without killing delegated Brain work (only stopBrain cancels Brain).
    voiceRef.current?.cancel(true, false);
    latest.current.onSettleBrains('Chamada encerrada');
    setOpen(false);
  }, []);

  const retry = useCallback(() => {
    setAttempt((n) => n + 1);
  }, []);

  const toggleMute = useCallback(() => {
    setMuted((prev) => {
      const next = !prev;
      voiceRef.current?.mute(next);
      if (next) {
        setSpoken(null);
        setMouthThinking(false);
      }
      return next;
    });
  }, []);

  // Local barge-in: invalidates Mouth speech epoch WITHOUT cancelling High Brain.
  const interrupt = useCallback(() => {
    voiceRef.current?.cancel(false, false);
    setSpoken(null);
    setMouthThinking(false);
  }, []);

  // Explicit stop-work: cancels in-flight High Brain job scoped strictly to `brainJobId`.
  const stopBrain = useCallback(() => {
    voiceRef.current?.cancel(false, true, brainJobId);
    setBrainJobId(null);
  }, [brainJobId]);

  const phase: VoicePhase =
    status !== 'live'
      ? 'ready'
      : muted
        ? 'paused'
        : spoken
          ? 'speaking'
          : mouthThinking || brainRunning
            ? 'thinking'
            : 'listening';

  return {
    open,
    status,
    phase,
    muted,
    spoken,
    brainRunning,
    error,
    barRef,
    start,
    end,
    retry,
    toggleMute,
    interrupt,
    stopBrain,
  };
}
