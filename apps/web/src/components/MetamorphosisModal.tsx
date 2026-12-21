import { useCallback, useEffect, useRef, useState } from 'react';
import { createPortal } from 'react-dom';
import {
  CURATED_PALETTES,
  CURATED_PETS,
  DEFAULT_VOICE_CONFIG,
  GUIDED_VOICE_PROMPTS,
  bestButtonInkContrast,
  contrastRatio,
  createAlexJob,
  encodeMonoPcm16Wav,
  revertIdentitySnapshot,
  updateIdentitySnapshot,
  type IdentityManifest,
  type IdentitySnapshot,
  type VoiceConfig,
} from '../lib/identityApi';
import { CloseIcon, MicIcon } from './icons';

interface MetamorphosisModalProps {
  open: boolean;
  initialBeat?: 1 | 2 | 3;
  snapshot: IdentitySnapshot;
  csrfToken?: string;
  onPreviewIdentity: (next: IdentityManifest) => void;
  onCommitted: (snap: IdentitySnapshot) => void;
  onJobQueued: () => void;
  onClose: () => void;
}

interface RecordedTake {
  promptIndex: number;
  promptText: string;
  durationSec: number;
  sampleRate: number;
  snrDb: number;
  clipPct: number;
  passed: boolean;
  wavBlob: Blob;
  wavUrl: string;
}

const MIN_SNR_DB = 25;
const MAX_CLIP_PCT = 0.1;
const MIN_TRAINING_TAKES = 50;
const MAX_TAKE_DURATION_SECS = 60;

export function MetamorphosisModal({
  open,
  initialBeat = 1,
  snapshot,
  csrfToken,
  onPreviewIdentity,
  onCommitted,
  onJobQueued,
  onClose,
}: MetamorphosisModalProps) {
  const [beat, setBeat] = useState<1 | 2 | 3>(initialBeat);
  const [draft, setDraft] = useState<IdentityManifest>(snapshot.identity);
  const [soul, setSoul] = useState<string>(snapshot.soul);
  const [voice, setVoice] = useState<VoiceConfig>(snapshot.voice);
  const [selectedPetPreset, setSelectedPetPreset] = useState<string>('owl-gold');
  const [customPetBrief, setCustomPetBrief] = useState<string>('');
  const [voiceMode, setVoiceMode] = useState<'default' | 'studio'>('default');
  const [consentChecked, setConsentChecked] = useState<boolean>(Boolean(snapshot.voice.consent_ref));
  const [consentRef, setConsentRef] = useState<string>(
    snapshot.voice.consent_ref ?? `consent-${new Date().toISOString().slice(0, 10)}`,
  );

  // Beat 3 guided 50-70 prompt recorder with 5s room-silence calibration + SNR/clipping gates
  const [promptIdx, setPromptIdx] = useState<number>(0);
  const [noiseFloorDbfs, setNoiseFloorDbfs] = useState<number | null>(null);
  const [calibrating, setCalibrating] = useState<boolean>(false);
  const [recording, setRecording] = useState<boolean>(false);
  const [takes, setTakes] = useState<Record<number, RecordedTake>>({});
  const [saving, setSaving] = useState<boolean>(false);
  const [statusMsg, setStatusMsg] = useState<string>('');
  const [errorMsg, setErrorMsg] = useState<string>('');

  const mediaRef = useRef<{
    stream: MediaStream;
    ctx: AudioContext;
    processor: ScriptProcessorNode;
    samples: number[];
    clipped: number;
    sampleRate: number;
    startedAt: number;
  } | null>(null);
  const calibrationTimerRef = useRef<number | null>(null);
  const captureGenRef = useRef<number>(0);
  const wasOpenRef = useRef<boolean>(false);
  const takesRef = useRef<Record<number, RecordedTake>>(takes);
  takesRef.current = takes;

  // Sync draft with committed snapshot when modal opens or snapshot changes; ONLY clear
  // status/error banners on open transitioning `false -> true` so commit/revert receipts stay visible.
  useEffect(() => {
    const justOpened = open && !wasOpenRef.current;
    wasOpenRef.current = open;
    if (!open) return;
    setDraft(snapshot.identity);
    setSoul(snapshot.soul);
    setVoice(snapshot.voice);
    if (justOpened) {
      setBeat(initialBeat);
      setErrorMsg('');
      setStatusMsg('');
    }
  }, [open, initialBeat, snapshot]);

  useEffect(() => {
    if (!open) return;
    const onKey = (e: KeyboardEvent) => {
      if (e.key === 'Escape') onClose();
    };
    document.addEventListener('keydown', onKey);
    return () => document.removeEventListener('keydown', onKey);
  }, [open, onClose]);

  const stopAudioCapture = useCallback(() => {
    captureGenRef.current += 1;
    if (calibrationTimerRef.current !== null) {
      window.clearTimeout(calibrationTimerRef.current);
      calibrationTimerRef.current = null;
    }
    const cap = mediaRef.current;
    if (cap) {
      cap.processor.onaudioprocess = null;
      cap.processor.disconnect();
      cap.stream.getTracks().forEach((t) => t.stop());
      void cap.ctx.close();
      mediaRef.current = null;
    }
    setRecording(false);
    setCalibrating(false);
  }, []);

  // Stop live microphone capture whenever the modal closes, user leaves Beat 3, or switches out of studio mode.
  useEffect(() => {
    if (!open || beat !== 3 || voiceMode !== 'studio') {
      stopAudioCapture();
    }
  }, [open, beat, voiceMode, stopAudioCapture]);

  // Clean up mic & object URLs strictly on unmount.
  useEffect(() => {
    return () => {
      stopAudioCapture();
      for (const take of Object.values(takesRef.current)) {
        URL.revokeObjectURL(take.wavUrl);
      }
    };
  }, [stopAudioCapture]);

  const nightTextRatio = contrastRatio(draft.night.fg, draft.night.bg);
  const nightAccentRatio = contrastRatio(draft.night.accent, draft.night.bg);
  const nightBtnRatio = bestButtonInkContrast(draft.night.accent);
  const dayTextRatio = contrastRatio(draft.day.fg, draft.day.bg);
  const dayAccentRatio = contrastRatio(draft.day.accent, draft.day.bg);
  const dayBtnRatio = bestButtonInkContrast(draft.day.accent);

  const wcagValid =
    (nightTextRatio ?? 0) >= 4.5 &&
    (nightAccentRatio ?? 0) >= 3.0 &&
    nightBtnRatio >= 4.5 &&
    (dayTextRatio ?? 0) >= 4.5 &&
    (dayAccentRatio ?? 0) >= 3.0 &&
    dayBtnRatio >= 4.5;

  const updateDraft = (next: IdentityManifest) => {
    setDraft(next);
    onPreviewIdentity(next);
  };

  const commitIdentity = async (
    message: string,
    opts?: { nextVoice?: VoiceConfig; useCommittedIdentity?: boolean },
  ) => {
    const identityPayload = opts?.useCommittedIdentity ? snapshot.identity : draft;
    const soulPayload = opts?.useCommittedIdentity ? snapshot.soul : soul;
    if (!opts?.useCommittedIdentity && !wcagValid) {
      setErrorMsg('Palette must pass WCAG 2.2 AA contrast before committing.');
      return;
    }
    setSaving(true);
    setErrorMsg('');
    setStatusMsg('');
    const res = await updateIdentitySnapshot(
      {
        identity: identityPayload,
        soul: soulPayload,
        voice: opts?.nextVoice ?? voice,
        commit_message: message,
      },
      csrfToken,
    );
    setSaving(false);
    if (res.ok && res.data) {
      onCommitted(res.data);
      setStatusMsg(
        `Committed to /alex/repo (${res.data.head_sha?.slice(0, 8) ?? 'HEAD'} · commit #${res.data.commit_count}).`,
      );
    } else {
      setErrorMsg(res.error ?? 'Failed to commit identity update.');
    }
  };

  const handleRevert = async () => {
    setSaving(true);
    setErrorMsg('');
    const res = await revertIdentitySnapshot(csrfToken);
    setSaving(false);
    if (res.ok && res.data) {
      onCommitted(res.data);
      onPreviewIdentity(res.data.identity);
      setStatusMsg(`Reverted cleanly to ${res.data.identity.name} (${res.data.head_sha?.slice(0, 8)}).`);
    } else {
      setErrorMsg(res.error ?? 'Revert unavailable.');
    }
  };

  const handleBakePet = async () => {
    setSaving(true);
    setErrorMsg('');
    const preset = CURATED_PETS.find((p) => p.id === selectedPetPreset);
    const trimmedBrief = customPetBrief.trim();
    const isCustom = trimmedBrief.length > 0;
    const boundedBrief = trimmedBrief.slice(0, 500);
    const res = await createAlexJob(
      {
        kind: 'pet.studio',
        title: isCustom ? 'Custom Pet Studio request' : `Pet preset: ${preset?.name ?? 'Alex Owl'}`,
        stage: 'Queued for headless Pet Studio runner',
        metadata: isCustom
          ? { mode: 'custom', brief: boundedBrief, brief_chars: trimmedBrief.length }
          : { mode: 'preset', character: preset?.character ?? 'owl', ink: preset?.ink ?? 'gold' },
      },
      csrfToken,
    );
    setSaving(false);
    if (res.ok) {
      setStatusMsg(
        'Pet Studio request saved in alex-jobs (queued for @automagik/pets/pet-studio worker).',
      );
      onJobQueued();
    } else {
      setErrorMsg(res.error ?? 'Could not queue Pet Studio request.');
    }
  };

  const runRoomSilenceCalibration = async () => {
    setErrorMsg('');
    setStatusMsg('');
    setNoiseFloorDbfs(null);
    if (!navigator.mediaDevices?.getUserMedia) {
      setErrorMsg('Microphone capture requires HTTPS or localhost.');
      return;
    }
    stopAudioCapture();
    const myGen = captureGenRef.current;
    setCalibrating(true);
    try {
      const stream = await navigator.mediaDevices.getUserMedia({ audio: true });
      if (myGen !== captureGenRef.current) {
        stream.getTracks().forEach((t) => t.stop());
        return;
      }
      let ctx: AudioContext | null = null;
      let proc: ScriptProcessorNode | null = null;
      try {
        ctx = new AudioContext();
        const src = ctx.createMediaStreamSource(stream);
        proc = ctx.createScriptProcessor(2048, 1, 1);
        const cap = {
          stream,
          ctx,
          processor: proc,
          samples: [] as number[],
          clipped: 0,
          sampleRate: ctx.sampleRate,
          startedAt: performance.now(),
        };
        let sumSq = 0;
        let count = 0;
        proc.onaudioprocess = (ev) => {
          if (myGen !== captureGenRef.current) return;
          const ch = ev.inputBuffer.getChannelData(0);
          for (let i = 0; i < ch.length; i += 1) {
            sumSq += ch[i] * ch[i];
            count += 1;
          }
        };
        src.connect(proc);
        proc.connect(ctx.destination);
        mediaRef.current = cap;

        await new Promise<void>((resolve) => {
          calibrationTimerRef.current = window.setTimeout(() => {
            calibrationTimerRef.current = null;
            resolve();
          }, 5000);
        });
        if (myGen !== captureGenRef.current) return;
        stopAudioCapture();
        if (count === 0) {
          setErrorMsg(
            'No audio samples were captured during the 5s calibration; verify microphone input and retry.',
          );
          return;
        }
        const rms = Math.sqrt(sumSq / count);
        const dbfs = 20 * Math.log10(Math.max(rms, 1e-6));
        setNoiseFloorDbfs(Number(dbfs.toFixed(1)));
        setStatusMsg(`Room silence calibrated: ${dbfs.toFixed(1)} dBFS.`);
      } catch (innerErr) {
        proc?.disconnect();
        stream.getTracks().forEach((t) => t.stop());
        if (ctx) void ctx.close();
        throw innerErr;
      }
    } catch (err) {
      if (myGen === captureGenRef.current) {
        stopAudioCapture();
        setErrorMsg(err instanceof Error ? err.message : 'Microphone calibration failed.');
      }
    }
  };

  const toggleRecordTake = async () => {
    setErrorMsg('');
    if (recording) {
      const cap = mediaRef.current;
      if (!cap) {
        setRecording(false);
        return;
      }
      if (noiseFloorDbfs === null) {
        stopAudioCapture();
        setErrorMsg('Calibrate 5s room silence first before scoring takes.');
        return;
      }
      const samplesSnapshot = cap.samples.slice();
      const sampleRate = cap.sampleRate;
      const clippedCount = cap.clipped;
      stopAudioCapture();

      if (samplesSnapshot.length === 0) {
        setErrorMsg('No audio samples were captured for this take; retry recording.');
        return;
      }
      if (!Number.isFinite(sampleRate) || sampleRate < 8000 || sampleRate > 192000) {
        setErrorMsg(
          `Unsupported microphone sample rate (${sampleRate} Hz); expected 8000..192000 Hz.`,
        );
        return;
      }
      const validatedRate = Math.round(sampleRate);
      // Compute duration strictly from the preserved WAV sample count & validated rate so
      // manifest and WAV header match 1:1.
      const durationSec = samplesSnapshot.length / validatedRate;
      const total = samplesSnapshot.length;
      let sumSq = 0;
      for (let i = 0; i < total; i += 1) {
        sumSq += samplesSnapshot[i] * samplesSnapshot[i];
      }
      const rms = Math.sqrt(sumSq / total);
      const speechDbfs = 20 * Math.log10(Math.max(rms, 1e-6));
      const snrDb = Number((speechDbfs - noiseFloorDbfs).toFixed(1));
      const clipPct = Number(((clippedCount / total) * 100).toFixed(3));
      const passed = snrDb >= MIN_SNR_DB && clipPct < MAX_CLIP_PCT;
      const wavBlob = encodeMonoPcm16Wav(samplesSnapshot, validatedRate);
      const wavUrl = URL.createObjectURL(wavBlob);
      const promptText = GUIDED_VOICE_PROMPTS[promptIdx];

      setTakes((prev) => {
        const old = prev[promptIdx];
        if (old) URL.revokeObjectURL(old.wavUrl);
        return {
          ...prev,
          [promptIdx]: {
            promptIndex: promptIdx,
            promptText,
            durationSec,
            sampleRate: validatedRate,
            snrDb,
            clipPct,
            passed,
            wavBlob,
            wavUrl,
          },
        };
      });
      if (passed && promptIdx + 1 < GUIDED_VOICE_PROMPTS.length) {
        setPromptIdx((i) => i + 1);
      }
      return;
    }

    if (noiseFloorDbfs === null) {
      setErrorMsg('Run 5s room silence calibration first so SNR is measured accurately.');
      return;
    }
    if (!navigator.mediaDevices?.getUserMedia) {
      setErrorMsg('Microphone capture requires HTTPS or localhost.');
      return;
    }
    stopAudioCapture();
    const myGen = captureGenRef.current;
    try {
      const stream = await navigator.mediaDevices.getUserMedia({ audio: true });
      if (myGen !== captureGenRef.current) {
        stream.getTracks().forEach((t) => t.stop());
        return;
      }
      let ctx: AudioContext | null = null;
      let proc: ScriptProcessorNode | null = null;
      try {
        ctx = new AudioContext();
        const src = ctx.createMediaStreamSource(stream);
        proc = ctx.createScriptProcessor(2048, 1, 1);
        const maxSamples = Math.round(ctx.sampleRate * MAX_TAKE_DURATION_SECS);
        const cap = {
          stream,
          ctx,
          processor: proc,
          samples: [] as number[],
          clipped: 0,
          sampleRate: ctx.sampleRate,
          startedAt: performance.now(),
        };
        proc.onaudioprocess = (ev) => {
          if (myGen !== captureGenRef.current) return;
          const ch = ev.inputBuffer.getChannelData(0);
          for (let i = 0; i < ch.length; i += 1) {
            if (cap.samples.length >= maxSamples) break;
            const s = ch[i];
            if (Math.abs(s) >= 0.99) cap.clipped += 1;
            cap.samples.push(s);
          }
        };
        src.connect(proc);
        proc.connect(ctx.destination);
        mediaRef.current = cap;
        setRecording(true);
      } catch (innerErr) {
        proc?.disconnect();
        stream.getTracks().forEach((t) => t.stop());
        if (ctx) void ctx.close();
        throw innerErr;
      }
    } catch (err) {
      if (myGen === captureGenRef.current) {
        stopAudioCapture();
        setErrorMsg(err instanceof Error ? err.message : 'Could not open microphone.');
      }
    }
  };

  const passedTakes = Object.values(takes)
    .filter((t) => t.passed)
    .sort((a, b) => a.promptIndex - b.promptIndex);
  const passedTakesCount = passedTakes.length;

  const handleExportVoiceManifest = () => {
    const manifest = {
      schema: 'alex.voice.studio.v1',
      provider: DEFAULT_VOICE_CONFIG.provider,
      base_model_sha: DEFAULT_VOICE_CONFIG.base_model_sha,
      consent_ref: consentRef.trim(),
      noise_floor_dbfs: noiseFloorDbfs,
      takes: passedTakes.map((t) => ({
        prompt_index: t.promptIndex,
        prompt_text: t.promptText,
        duration_sec: t.durationSec,
        sample_rate_hz: t.sampleRate,
        snr_db: t.snrDb,
        clip_pct: t.clipPct,
        wav_bytes: t.wavBlob.size,
      })),
    };
    const blob = new Blob([JSON.stringify(manifest, null, 2)], { type: 'application/json' });
    const url = URL.createObjectURL(blob);
    const a = document.createElement('a');
    a.href = url;
    a.download = `voxcpm2-studio-manifest-${passedTakesCount}-takes.json`;
    a.click();
    window.setTimeout(() => URL.revokeObjectURL(url), 1000);
  };

  const handleQueueVoiceTraining = async () => {
    if (!consentChecked || !consentRef.trim()) {
      setErrorMsg('Explicit voice-owner consent reference is required before queueing.');
      return;
    }
    if (noiseFloorDbfs === null) {
      setErrorMsg('5s room silence calibration is required.');
      return;
    }
    if (passedTakesCount < MIN_TRAINING_TAKES) {
      setErrorMsg(
        `Record at least ${MIN_TRAINING_TAKES} passing takes (SNR >= ${MIN_SNR_DB} dB, clipping < ${MAX_CLIP_PCT}%) before queueing VoxCPM2 LoRA training.`,
      );
      return;
    }
    setSaving(true);
    setErrorMsg('');
    const totalWavBytes = passedTakes.reduce((acc, t) => acc + t.wavBlob.size, 0);
    const captureSampleRatesHz = Array.from(new Set(passedTakes.map((t) => Math.round(t.sampleRate))));
    const res = await createAlexJob(
      {
        kind: 'voice.train',
        title: `VoxCPM2 LoRA request (${passedTakesCount} takes)`,
        stage: 'Queued for VoxCPM2 LoRA trainer (export WAV takes for upload)',
        metadata: {
          provider: 'openbmb/VoxCPM2',
          base_model_sha: DEFAULT_VOICE_CONFIG.base_model_sha,
          consent_ref: consentRef.trim(),
          noise_floor_dbfs: noiseFloorDbfs,
          takes_passed: passedTakesCount,
          total_wav_bytes: totalWavBytes,
          capture_sample_rates_hz: captureSampleRatesHz,
          target_sample_rate_hz: 48000,
        },
      },
      csrfToken,
    );
    setSaving(false);
    if (res.ok) {
      setStatusMsg(
        `VoxCPM2 LoRA job queued (${passedTakesCount} verified takes retained locally — export manifest/WAVs before closing).`,
      );
      onJobQueued();
    } else {
      setErrorMsg(res.error ?? 'Could not queue voice training job.');
    }
  };

  if (!open) return null;

  return createPortal(
    <div className="rfc7-modal-backdrop" role="dialog" aria-modal="true" aria-label="Shape your Alex">
      <div className="rfc7-modal">
        <header className="rfc7-modal-head">
          <div>
            <p className="rfc7-eyebrow">Git-Versioned Identity · alex.identity.v1</p>
            <h2>Shape your Alex</h2>
          </div>
          <div className="rfc7-beat-pills" role="tablist" aria-label="Onboarding beats">
            <button
              type="button"
              role="tab"
              aria-selected={beat === 1}
              className={beat === 1 ? 'rfc7-tab is-active' : 'rfc7-tab'}
              onClick={() => setBeat(1)}
            >
              1 · Name &amp; Palette
            </button>
            <button
              type="button"
              role="tab"
              aria-selected={beat === 2}
              className={beat === 2 ? 'rfc7-tab is-active' : 'rfc7-tab'}
              onClick={() => setBeat(2)}
            >
              2 · Living Pet
            </button>
            <button
              type="button"
              role="tab"
              aria-selected={beat === 3}
              className={beat === 3 ? 'rfc7-tab is-active' : 'rfc7-tab'}
              onClick={() => setBeat(3)}
            >
              3 · Voice (VoxCPM2)
            </button>
          </div>
          <button type="button" className="rfc7-icon-btn" aria-label="Close" onClick={onClose}>
            <CloseIcon size={16} />
          </button>
        </header>

        {statusMsg && <div className="rfc7-notice">{statusMsg}</div>}
        {errorMsg && <div className="rfc7-error">{errorMsg}</div>}

        <div className="rfc7-modal-body">
          {beat === 1 && (
            <div className="rfc7-beat-grid">
              <div className="rfc7-form-col">
                <label>
                  <span>Name</span>
                  <input
                    type="text"
                    maxLength={64}
                    value={draft.name}
                    onChange={(e) => updateDraft({ ...draft, name: e.target.value })}
                  />
                </label>
                <label>
                  <span>Tagline</span>
                  <input
                    type="text"
                    maxLength={160}
                    value={draft.tagline}
                    onChange={(e) => updateDraft({ ...draft, tagline: e.target.value })}
                  />
                </label>
                <label>
                  <span>Creator handle</span>
                  <input
                    type="text"
                    maxLength={64}
                    value={draft.creator.handle}
                    onChange={(e) =>
                      updateDraft({ ...draft, creator: { handle: e.target.value } })
                    }
                  />
                </label>
                <label>
                  <span>SOUL.md (portable persona &amp; principles)</span>
                  <textarea
                    rows={6}
                    value={soul}
                    onChange={(e) => setSoul(e.target.value)}
                  />
                </label>
              </div>

              <div className="rfc7-palette-col">
                <span className="rfc7-label-sm">Curated WCAG 2.2 AA Palettes</span>
                <div className="rfc7-swatch-grid">
                  {CURATED_PALETTES.map((p) => (
                    <button
                      key={p.id}
                      type="button"
                      className="rfc7-swatch"
                      onClick={() =>
                        updateDraft({
                          ...draft,
                          night: p.night,
                          day: p.day,
                          orb: p.orb,
                          tui: p.tui,
                        })
                      }
                    >
                      <span className="rfc7-swatch-dots" aria-hidden="true">
                        <i style={{ background: p.night.bg }} />
                        <i style={{ background: p.night.accent }} />
                        <i style={{ background: p.day.bg }} />
                      </span>
                      <span>{p.label}</span>
                    </button>
                  ))}
                </div>

                <div className="rfc7-contrast-card">
                  <div>
                    <strong>Night AA Check</strong>
                    <span>
                      Text {nightTextRatio?.toFixed(1) ?? '—'}:1 · Accent{' '}
                      {nightAccentRatio?.toFixed(1) ?? '—'}:1 · Button {nightBtnRatio.toFixed(1)}:1
                    </span>
                  </div>
                  <div>
                    <strong>Day AA Check</strong>
                    <span>
                      Text {dayTextRatio?.toFixed(1) ?? '—'}:1 · Accent{' '}
                      {dayAccentRatio?.toFixed(1) ?? '—'}:1 · Button {dayBtnRatio.toFixed(1)}:1
                    </span>
                  </div>
                  <span className="rfc7-badge" data-mode={wcagValid ? 'control' : 'observe'}>
                    {wcagValid ? 'WCAG 2.2 AA PASS' : 'Needs Text/Btn >=4.5 · Accent >=3.0'}
                  </span>
                </div>

                <div className="rfc7-color-inputs">
                  <label>
                    <span>Night BG</span>
                    <input
                      type="color"
                      value={draft.night.bg}
                      onChange={(e) =>
                        updateDraft({ ...draft, night: { ...draft.night, bg: e.target.value } })
                      }
                    />
                  </label>
                  <label>
                    <span>Night FG</span>
                    <input
                      type="color"
                      value={draft.night.fg}
                      onChange={(e) =>
                        updateDraft({ ...draft, night: { ...draft.night, fg: e.target.value } })
                      }
                    />
                  </label>
                  <label>
                    <span>Night Accent</span>
                    <input
                      type="color"
                      value={draft.night.accent}
                      onChange={(e) =>
                        updateDraft({
                          ...draft,
                          night: { ...draft.night, accent: e.target.value },
                          tui: e.target.value,
                        })
                      }
                    />
                  </label>
                  <label>
                    <span>Orb Primary</span>
                    <input
                      type="color"
                      value={draft.orb[0]}
                      onChange={(e) =>
                        updateDraft({ ...draft, orb: [e.target.value, draft.orb[1]] })
                      }
                    />
                  </label>
                </div>
              </div>
            </div>
          )}

          {beat === 2 && (
            <div className="rfc7-pet-beat">
              <p className="rfc7-muted-note">
                Keep the default Alex Owl, choose an <code>automagik-pets</code> preset, or launch
                a non-blocking Custom Pet Studio job backed by Alexandria image generation.
              </p>
              <div className="rfc7-pet-grid">
                {CURATED_PETS.map((pet) => (
                  <button
                    key={pet.id}
                    type="button"
                    className={
                      selectedPetPreset === pet.id && !customPetBrief.trim()
                        ? 'rfc7-pet-card is-selected'
                        : 'rfc7-pet-card'
                    }
                    onClick={() => {
                      setSelectedPetPreset(pet.id);
                      setCustomPetBrief('');
                    }}
                  >
                    <span className="rfc7-pet-glyph" aria-hidden="true">
                      {pet.glyph}
                    </span>
                    <strong>{pet.name}</strong>
                    <span>{pet.note}</span>
                  </button>
                ))}
              </div>
              <label className="rfc7-custom-pet">
                <span>Or describe a custom living pet (launches headless Pet Studio job)</span>
                <textarea
                  rows={3}
                  value={customPetBrief}
                  onChange={(e) => setCustomPetBrief(e.target.value)}
                  placeholder="e.g. A small brass observatory owl wearing warm ivory spectacles…"
                />
              </label>
              <div className="rfc7-row-actions">
                <button
                  type="button"
                  className="rfc7-btn-gold"
                  disabled={saving}
                  onClick={handleBakePet}
                >
                  {customPetBrief.trim() ? 'Queue Custom Pet Job' : 'Queue Selected Pet Job'}
                </button>
                <button type="button" className="rfc7-btn-ghost" onClick={() => setBeat(3)}>
                  Skip to Voice →
                </button>
              </div>
            </div>
          )}

          {beat === 3 && (
            <div className="rfc7-voice-beat">
              <div className="rfc7-voice-modes">
                <button
                  type="button"
                  className={voiceMode === 'default' ? 'rfc7-pet-card is-selected' : 'rfc7-pet-card'}
                  onClick={() => setVoiceMode('default')}
                >
                  <strong>Default Alex Voice</strong>
                  <span>openbmb/VoxCPM2 (Apache-2.0) · 48 kHz · instant</span>
                </button>
                <button
                  type="button"
                  className={voiceMode === 'studio' ? 'rfc7-pet-card is-selected' : 'rfc7-pet-card'}
                  onClick={() => setVoiceMode('studio')}
                >
                  <strong>Guided Studio Recorder (50–70 prompts)</strong>
                  <span>Custom VoxCPM2 LoRA · 16 kHz → 48 kHz · revocable consent</span>
                </button>
              </div>

              {voiceMode === 'default' ? (
                <div className="rfc7-studio-card">
                  <p>
                    Base model: <code>{DEFAULT_VOICE_CONFIG.provider}</code> @{' '}
                    <code>{DEFAULT_VOICE_CONFIG.base_model_sha.slice(0, 12)}</code> (48 kHz).
                  </p>
                  <button
                    type="button"
                    className="rfc7-btn-gold"
                    disabled={saving}
                    onClick={() =>
                      commitIdentity('chore(identity): use default openbmb/VoxCPM2 voice', {
                        nextVoice: DEFAULT_VOICE_CONFIG,
                        useCommittedIdentity: true,
                      })
                    }
                  >
                    Save Default Voice to /alex/repo
                  </button>
                </div>
              ) : (
                <div className="rfc7-studio-card">
                  <div className="rfc7-consent-row">
                    <label className="rfc7-checkbox">
                      <input
                        type="checkbox"
                        checked={consentChecked}
                        onChange={(e) => setConsentChecked(e.target.checked)}
                      />
                      <span>
                        I am the recorded speaker (or hold explicit revocable consent). Raw audio
                        stays strictly in <code>/alex/runtime/voice-raw/</code> and never enters Git.
                      </span>
                    </label>
                    <input
                      type="text"
                      value={consentRef}
                      onChange={(e) => setConsentRef(e.target.value)}
                      placeholder="Opaque consent_ref"
                    />
                  </div>

                  <div className="rfc7-calibration-row">
                    <button
                      type="button"
                      className="rfc7-btn-ghost"
                      disabled={calibrating || recording}
                      onClick={runRoomSilenceCalibration}
                    >
                      {calibrating ? 'Measuring 5s room silence…' : '1. Calibrate 5s Room Silence'}
                    </button>
                    <span>
                      Noise floor:{' '}
                      <strong>{noiseFloorDbfs !== null ? `${noiseFloorDbfs} dBFS` : 'Not calibrated'}</strong>{' '}
                      · Gate: SNR ≥ {MIN_SNR_DB} dB, clipping &lt; {MAX_CLIP_PCT}%
                    </span>
                  </div>

                  <div className="rfc7-prompt-box">
                    <div className="rfc7-prompt-meta">
                      <span>
                        Prompt {promptIdx + 1} / {GUIDED_VOICE_PROMPTS.length}
                      </span>
                      <span>
                        Passed takes: <strong>{passedTakesCount}</strong> (target 50–70)
                      </span>
                    </div>
                    <blockquote>{GUIDED_VOICE_PROMPTS[promptIdx]}</blockquote>
                    {takes[promptIdx] && (
                      <div className="rfc7-take-metrics">
                        <span>
                          Take: {takes[promptIdx].durationSec.toFixed(1)}s · SNR{' '}
                          {takes[promptIdx].snrDb} dB · Clipping {takes[promptIdx].clipPct}% ·{' '}
                          <strong>{takes[promptIdx].passed ? 'PASS' : 'Retake suggested'}</strong>
                        </span>
                        <audio controls preload="none" src={takes[promptIdx].wavUrl} />
                        <a
                          className="rfc7-btn-ghost"
                          href={takes[promptIdx].wavUrl}
                          download={`take-${String(promptIdx + 1).padStart(2, '0')}.wav`}
                        >
                          Save WAV
                        </a>
                      </div>
                    )}
                    <div className="rfc7-row-actions">
                      <button
                        type="button"
                        className={recording ? 'rfc7-btn-danger' : 'rfc7-btn-gold'}
                        disabled={calibrating || (!recording && noiseFloorDbfs === null)}
                        title={
                          noiseFloorDbfs === null
                            ? 'Calibrate 5s room silence first'
                            : 'Record current prompt'
                        }
                        onClick={toggleRecordTake}
                      >
                        <MicIcon size={14} />{' '}
                        {recording
                          ? 'Stop & Score Take'
                          : noiseFloorDbfs === null
                            ? '2. Calibrate Silence First'
                            : '2. Record Take'}
                      </button>
                      <button
                        type="button"
                        className="rfc7-btn-ghost"
                        disabled={promptIdx === 0 || recording}
                        onClick={() => setPromptIdx((i) => Math.max(0, i - 1))}
                      >
                        Prev
                      </button>
                      <button
                        type="button"
                        className="rfc7-btn-ghost"
                        disabled={promptIdx + 1 >= GUIDED_VOICE_PROMPTS.length || recording}
                        onClick={() =>
                          setPromptIdx((i) => Math.min(GUIDED_VOICE_PROMPTS.length - 1, i + 1))
                        }
                      >
                        Next
                      </button>
                    </div>
                  </div>

                  <div className="rfc7-row-actions">
                    <button
                      type="button"
                      className="rfc7-btn-gold"
                      disabled={
                        saving ||
                        !consentChecked ||
                        noiseFloorDbfs === null ||
                        passedTakesCount < MIN_TRAINING_TAKES
                      }
                      onClick={handleQueueVoiceTraining}
                    >
                      Queue VoxCPM2 LoRA Job ({passedTakesCount}/{MIN_TRAINING_TAKES} takes)
                    </button>
                    {passedTakesCount > 0 && (
                      <button
                        type="button"
                        className="rfc7-btn-ghost"
                        onClick={handleExportVoiceManifest}
                      >
                        Export Studio Manifest ({passedTakesCount})
                      </button>
                    )}
                  </div>
                </div>
              )}
            </div>
          )}
        </div>

        <footer className="rfc7-modal-foot">
          <div className="rfc7-commit-meta">
            <span>
              HEAD: <code>{snapshot.head_sha?.slice(0, 8) ?? 'uncommitted'}</code> ·{' '}
              {snapshot.commit_count} commit{snapshot.commit_count === 1 ? '' : 's'}
            </span>
            {snapshot.commit_count > 1 && (
              <button
                type="button"
                className="rfc7-btn-ghost"
                disabled={saving}
                onClick={handleRevert}
              >
                Revert last change
              </button>
            )}
          </div>
          <div className="rfc7-row-actions">
            {beat === 1 && (
              <button
                type="button"
                className="rfc7-btn-gold"
                disabled={saving || !wcagValid}
                onClick={() => commitIdentity(`feat(identity): shape ${draft.name}`)}
              >
                {saving ? 'Committing…' : 'Commit Identity'}
              </button>
            )}
            <button type="button" className="rfc7-btn-ghost" onClick={onClose}>
              Done
            </button>
          </div>
        </footer>
      </div>
    </div>,
    document.body,
  );
}
