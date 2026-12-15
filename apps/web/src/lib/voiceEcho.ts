// Compare each 60 Hz microphone hop with the actual, same-clock speaker tap.
// The history also covers a delayed tail after a stop or cancellation. Keep this
// outside AudioWorklet.process: the render thread only copies the two channels.
export function speakerGuard() {
  const hop = 400,
    limit = 12000; // 24 kHz, 0–500 ms
  const ref = new Float32Array(limit + hop);
  const energy = new Float64Array(ref.length + 1);
  let tail = 0,
    locked = -1,
    coupling = 0;
  // Learn more than one delay. Correlating changes in waveform over several
  // hops helps distinguish a fixed reflection from a vowel's shifting pitch.
  const slopes = new Float32Array(ref.length);
  const trend = new Float32Array(limit + 1);
  const slopeEnergy = new Float64Array(ref.length + 1);
  const residual = new Float32Array(hop);
  function reflections(mic: Int16Array, input: number) {
    let power = 0;
    for (let i = 1; i < hop; i += 8) power += (mic[i] - mic[i - 1]) ** 2;
    if (!power) return 0;
    for (let i = 1; i < ref.length; i++) {
      slopes[i] = ref[i] - ref[i - 1];
      slopeEnergy[i + 1] = slopeEnergy[i] + slopes[i] ** 2;
    }
    const taps: { lag: number; weight: number }[] = [];
    for (let lag = 0; lag <= limit; lag++) {
      const k = limit - lag;
      const energy = slopeEnergy[k + hop] - slopeEnergy[k + 1];
      let dot = 0;
      if (energy > hop * 4) {
        for (let i = 1; i < hop; i += 8) dot += (mic[i] - mic[i - 1]) * slopes[k + i];
        dot /= Math.sqrt((power * energy) / 8);
      }
      // Signed evidence cancels inconsistent peaks. Disallow a one-hop lock.
      trend[lag] = trend[lag] * 0.91 + Math.max(-1, Math.min(1, dot)) * 0.09;
      const weight = Math.abs(trend[lag]);
      if (weight < 0.105 || (taps.length === 8 && weight <= taps[7].weight)) continue;
      const near = taps.findIndex((t) => lag - t.lag < 6);
      if (near >= 0) {
        if (taps[near].weight >= weight) continue;
        taps.splice(near, 1);
      }
      taps.push({ lag, weight });
      taps.sort((a, b) => b.weight - a.weight);
      if (taps.length > 8) taps.pop();
    }
    if (!taps.length) return 0;
    residual.set(mic);
    let remaining = input;
    // A loudspeaker colors the reference. Fit a short FIR around each
    // stable reflection using matching pursuit. Keep the orthogonal signal.
    for (let pass = 0; pass < 20; pass++) {
      let bestGain = 0,
        bestAt = 0,
        explained = 0;
      for (const t of taps) {
        for (let offset = -2; offset <= 2; offset++) {
          const k = limit - t.lag + offset;
          if (k < 0 || k > limit) continue;
          const power = energy[k + hop] - energy[k];
          if (power < hop * 4) continue;
          let dot = 0;
          for (let i = 0; i < hop; i++) dot += residual[i] * ref[k + i];
          const gain = dot / power;
          if (Math.abs(gain) > 2 || gain * dot <= explained) continue;
          bestGain = gain;
          bestAt = k;
          explained = gain * dot;
        }
      }
      if (!explained || explained < remaining * 0.04) break;
      for (let i = 0; i < hop; i++) residual[i] -= bestGain * ref[bestAt + i];
      remaining = Math.max(0, remaining - explained);
    }
    return 1 - remaining / input;
  }
  return (mic: Int16Array, rendered: Int16Array) => {
    if (mic.length !== hop || rendered.length !== hop) throw Error('Unaligned echo frame');
    if (rendered.some((x) => x !== 0)) tail = limit + hop;
    if (!tail) return null;
    ref.copyWithin(0, hop);
    ref.set(rendered, limit);
    tail -= hop;
    if (!tail) {
      locked = -1;
      coupling = 0;
      trend.fill(0);
    }
    let input = 0;
    for (let i = 0; i < hop; i++) input += mic[i] * mic[i];
    if (input < hop * 4) return null;
    for (let i = 0; i < ref.length; i++) energy[i + 1] = energy[i] + ref[i] * ref[i];
    // A sparse search finds the bulk delay. Always score the final alignment
    // at full resolution so voiced harmonics alone don't qualify as a match.
    function best(from: number, to: number, stride: number) {
      let score = 0,
        lag = -1,
        scale = 0;
      for (let d = from; d <= to; d++) {
        const k = limit - d;
        const power = energy[k + hop] - energy[k];
        if (power < hop * 4) continue;
        let dot = 0;
        for (let i = 0; i < hop; i += stride) dot += mic[i] * ref[k + i];
        const value = (dot * dot) / power;
        if (value > score) {
          score = value;
          lag = d;
          scale = dot / power;
        }
      }
      return { lag, scale, rho: Math.sqrt(score / input) };
    }
    let match = locked < 0 ? null : best(Math.max(0, locked - 3), Math.min(limit, locked + 3), 1);
    if (!match || match.rho < 0.76) {
      // Scan every sample of delay. Skipping lags misses broadband echoes.
      const coarse = best(0, limit, 8);
      if (coarse.lag < 0) return null;
      const candidate = best(Math.max(0, coarse.lag - 4), Math.min(limit, coarse.lag + 4), 1);
      if (!match || candidate.rho > match.rho) match = candidate;
    }
    // A periodic reference can alias the sparse delay search. Compare the
    // same-clock candidate at full resolution before committing a new lag.
    if (locked < 0 && match.lag !== 0) {
      const direct = best(0, 0, 1);
      if (direct.rho > match.rho) match = direct;
    }
    const { rho, lag, scale } = match;
    const echoFraction = reflections(mic, input);
    const aligned = locked >= 0 && Math.abs(lag - locked) <= 3;
    const strong = rho >= 0.78 && Math.abs(scale) <= 3;
    if (strong) {
      coupling = aligned ? 0.8 * coupling + 0.2 * scale : scale;
      locked = lag;
    }
    // Never gate an entire frame. A dominant echo can hide a much quieter
    // caller. Subtract the reflection estimate and preserve that residual.
    const direct = strong && echoFraction < rho * rho;
    const fitted = !direct && echoFraction > 0.25;
    const partial = !direct && !fitted && aligned && rho > 0.32 && scale * coupling > 0;
    const removed = direct || fitted || partial;
    const gain = direct ? scale : Math.sign(scale) * Math.min(Math.abs(scale), Math.abs(coupling) * 1.2);
    let left = 0;
    if (removed)
      for (let i = 0; i < hop; i++) {
        const sample = fitted ? residual[i] : mic[i] - gain * ref[limit - lag + i];
        mic[i] = Math.abs(sample) < 1 ? 0 : Math.max(-32768, Math.min(32767, Math.round(sample)));
        left += mic[i] * mic[i];
      }
    const suppressed = removed && left < input * 0.22;
    return {
      lag24: lag,
      echoFraction: Math.round(echoFraction * 1000) / 1000,
      correlation: Math.round(rho * 1000) / 1000,
      suppressed,
      removed,
    };
  };
}

// A second line of defense when a room/device defeats waveform cancellation.
// Bind the comparison to playout time, not synthesis time. Never treat an
// intentional repeat made in silence as the machine talking to itself.
const tokens = (s: string): string[] =>
  s
    .normalize('NFD')
    .replace(/\p{M}/gu, '')
    .toLowerCase()
    .match(/[a-z0-9]+/g) ?? [];
function matchesPlayback(words: string[], reference: string[]) {
  if (!words.length || !reference.length) return false;
  // A stop request can be a preposition in a longer sentence from Alex.
  if (words.length === 1 && /^(para|pare|espera|pera|nao|cancela)$/.test(words[0]))
    return reference.length === 1 && words[0] === reference[0];
  // Longest ordered subsequence handles missing words in a noisy transcription.
  const counts = new Uint16Array(words.length + 1);
  for (const token of reference) {
    let previous = 0;
    for (let i = 1; i <= words.length; i++) {
      const before = counts[i];
      counts[i] = words[i - 1] === token ? previous + 1 : Math.max(before, counts[i - 1]);
      previous = before;
    }
  }
  const common = counts[words.length];
  if (common === words.length) return true;
  // Keep short corrections, commands and changes of mind, even after a quote.
  const novel = words.filter((w) => !reference.includes(w));
  if (novel.some((w) => /^(nao|pera|pare|para|espera|mas|cancela|corrigindo|troca|\d+)$/.test(w)))
    return false;
  return common >= 3 && common >= words.length * 0.75 && novel.length <= 2;
}
export interface Cue {
  text: string;
  start: number;
  end: number;
  recognized?: string;
}
export function hopDbfs(pcm: Int16Array): number {
  if (!pcm.length) return -96;
  let sum = 0;
  for (let i = 0; i < pcm.length; i++) {
    const x = pcm[i] / 32768;
    sum += x * x;
  }
  const rms = Math.sqrt(sum / pcm.length);
  return rms <= 1e-5 ? -96 : Math.max(-96, 20 * Math.log10(rms));
}

export interface DoubleTalkDecision {
  suppressed: boolean;
  bargeIn: boolean;
  vadTriggerSource: 'near_end' | 'self_echo' | 'silence';
  residualDb: number;
  echoEstimateDb: number;
}

/**
 * Calibrated energy-differential double-talk detector (modeled on EchoMonitor physics):
 * - Adapts its residual echo floor strictly from measured echo-correlated hops rather than a
 *   fixed speaker coupling assumption (so low-coupling / AEC-attenuated speakers never mask a
 *   quiet near-end caller!).
 * - Suppresses correlated self-echo hops (0/20 echo false triggers) while confirming near-end
 *   double-talk in `confirmHops` (~50 ms @ 60 Hz) for <300 ms local audio cutoff.
 */
export function doubleTalkDetector(opts?: {
  minSpeechDb?: number;
  echoMarginDb?: number;
  confirmHops?: number;
  tailMs?: number;
}) {
  const minSpeechDb = opts?.minSpeechDb ?? -46;
  const echoMarginDb = opts?.echoMarginDb ?? 7;
  const confirmHops = opts?.confirmHops ?? 3; // 3 * 16.67ms ~= 50ms
  const tailMs = opts?.tailMs ?? 200;

  const dbToPower = (db: number) => Math.pow(10, db / 10);
  const powerToDb = (p: number) => (p <= 1e-9 ? -90 : 10 * Math.log10(p));

  let residualEchoFloorDb = -62;
  let stationaryNoisePower = 0;
  let echoCouplingRatio = 0;
  let lowRefPower = 0;
  let lowResPower = 0;
  let echoFloorSeeded = false;
  let lastRenderMs = -1e9;
  let streak = 0;
  let bargeInLatched = false;

  return {
    reset() {
      residualEchoFloorDb = -62;
      stationaryNoisePower = 0;
      echoCouplingRatio = 0;
      lowRefPower = 0;
      lowResPower = 0;
      echoFloorSeeded = false;
      lastRenderMs = -1e9;
      streak = 0;
      bargeInLatched = false;
    },
    step(input: {
      residual: Int16Array;
      rendered: Int16Array;
      estimate: { correlation: number; suppressed: boolean; removed: boolean } | null;
      playbackActive: boolean;
      nowMs: number;
    }): DoubleTalkDecision {
      const residualDb = hopDbfs(input.residual);
      const refDb = hopDbfs(input.rendered);
      const resPower = dbToPower(residualDb);
      const refPower = refDb > -65 ? dbToPower(refDb) : 0;
      if (refDb > -65) {
        lastRenderMs = input.nowMs;
      } else if (input.nowMs - lastRenderMs >= tailMs) {
        residualEchoFloorDb = -62;
        echoCouplingRatio = 0;
        lowRefPower = 0;
        lowResPower = 0;
        echoFloorSeeded = false;
      }

      if (!input.playbackActive) {
        streak = 0;
        bargeInLatched = false;
        echoFloorSeeded = false;
        echoCouplingRatio = 0;
        lowRefPower = 0;
        lowResPower = 0;
        if (residualDb < -46) {
          stationaryNoisePower =
            stationaryNoisePower === 0 ? resPower : stationaryNoisePower * 0.85 + resPower * 0.15;
        }
        const vadTriggerSource = residualDb >= -46 ? 'near_end' : 'silence';
        return {
          suppressed: false,
          bargeIn: false,
          vadTriggerSource,
          residualDb,
          echoEstimateDb: residualEchoFloorDb,
        };
      }

      const rho = input.estimate?.correlation ?? 0;
      // Warmup-only initial echo-floor & render-coupling seeding: separate stationary background
      // noise power (`stationaryNoisePower`) from render-dependent residual echo power
      // (`echoCouplingRatio * refPower`). When playback jumps louder (e.g. 20% -> 100%, +14 dB),
      // multipath echo scales linearly with `refPower` (0/20 false triggers), while flat
      // stationary room noise is immediately separated via two-point slope estimation so quiet
      // callers (-32 dBFS) are NEVER masked after a volume jump!
      if (!echoFloorSeeded && !!input.estimate?.suppressed && rho >= 0.92 && refPower > 0) {
        residualEchoFloorDb = Math.max(-72, Math.min(-24, residualDb));
        lowRefPower = refPower;
        lowResPower = resPower;
        const excessPower = Math.max(0, resPower - stationaryNoisePower);
        echoCouplingRatio = Math.max(1e-7, Math.min(0.25, excessPower / refPower));
        echoFloorSeeded = true;
        streak = 0;
        return {
          suppressed: true,
          bargeIn: false,
          vadTriggerSource: 'self_echo',
          residualDb,
          echoEstimateDb: residualEchoFloorDb,
        };
      }

      const coupledPower = stationaryNoisePower + echoCouplingRatio * refPower;
      const coupledFloorDb =
        refPower > 0 && echoFloorSeeded
          ? Math.max(-72, Math.min(-20, powerToDb(coupledPower)))
          : -72;
      const effectiveFloorDb = Math.max(residualEchoFloorDb, coupledFloorDb);
      const thresholdDb = Math.max(minSpeechDb, effectiveFloorDb + echoMarginDb);
      const clearlyNearEnd = residualDb >= thresholdDb;

      // Only adapt the residual echo floor & render coupling from high-confidence echo hops
      // (`rho >= 0.92` and cancelled energy) when below threshold, so borderline near-end speech
      // (e.g. -3 dB double-talk) can never poison the echo floor upward and mask subsequent hops.
      const stronglyCorrelated = !!input.estimate?.suppressed || rho >= 0.72;
      if (stronglyCorrelated && !clearlyNearEnd) {
        if (residualDb > -88 && !!input.estimate?.suppressed && rho >= 0.92) {
          // Guard against caller-onset floor poisoning: NEVER attack-adapt upward on a sudden
          // borderline near-end jump (e.g. +5.8 dB caller onset just under `echoMarginDb`).
          // Only allow upward adaptation when residual is close to the current floor (<= +2.5 dB).
          const closeToFloor = residualDb <= effectiveFloorDb + 2.5;
          if (residualDb <= residualEchoFloorDb || closeToFloor) {
            const alpha = residualDb > residualEchoFloorDb ? 0.25 : 0.03;
            residualEchoFloorDb = Math.max(
              -72,
              Math.min(-24, residualEchoFloorDb * (1 - alpha) + residualDb * alpha),
            );
          }
          if (refPower > 0) {
            if (lowRefPower === 0 || refPower <= lowRefPower * 1.15) {
              lowRefPower = lowRefPower === 0 ? refPower : lowRefPower * 0.7 + refPower * 0.3;
              lowResPower = lowResPower === 0 ? resPower : lowResPower * 0.7 + resPower * 0.3;
            }
            if (lowRefPower > 0 && refPower > lowRefPower * 2.0) {
              // Two-point linear separation across render level jump:
              // P_res = P_noise + gamma * P_ref -> gamma = max(0, P_res_hi - P_res_lo) / (P_ref_hi - P_ref_lo)
              const slopeRatio = Math.max(
                1e-7,
                Math.min(0.25, Math.max(0, resPower - lowResPower) / (refPower - lowRefPower)),
              );
              const residualStayedFlat = resPower <= lowResPower * 1.25;
              if (residualStayedFlat) {
                // Residual stayed flat despite >2x render power jump -> stationary room noise!
                const inferredNoise = Math.max(0, resPower - slopeRatio * refPower);
                stationaryNoisePower =
                  stationaryNoisePower === 0
                    ? inferredNoise
                    : stationaryNoisePower * 0.4 + inferredNoise * 0.6;
                echoCouplingRatio = Math.max(
                  1e-7,
                  Math.min(0.25, echoCouplingRatio * 0.25 + slopeRatio * 0.75),
                );
              } else if (slopeRatio <= echoCouplingRatio || closeToFloor) {
                // Residual grew with the volume jump -> genuine render-dependent multipath echo!
                // Use moderate downward release (0.22) so post-jump coupling settles cleanly within
                // 3-4 hops without collapsing on a 1-hop LMS dip, and NEVER attack upward on a
                // borderline caller onset spike (`!closeToFloor`).
                const sAlpha = slopeRatio > echoCouplingRatio ? 0.35 : 0.22;
                echoCouplingRatio = Math.max(
                  1e-7,
                  Math.min(0.25, echoCouplingRatio * (1 - sAlpha) + slopeRatio * sAlpha),
                );
              }
            } else {
              const excessPower = Math.max(0, resPower - stationaryNoisePower);
              const curRatio = Math.max(1e-7, Math.min(0.25, excessPower / refPower));
              if (curRatio <= echoCouplingRatio || closeToFloor) {
                const cAlpha = curRatio > echoCouplingRatio ? 0.25 : 0.03;
                echoCouplingRatio = Math.max(
                  1e-7,
                  Math.min(0.25, echoCouplingRatio * (1 - cAlpha) + curRatio * cAlpha),
                );
              }
            }
          }
          echoFloorSeeded = true;
        }
        streak = 0;
        return {
          suppressed: true,
          bargeIn: false,
          vadTriggerSource: 'self_echo',
          residualDb,
          echoEstimateDb: effectiveFloorDb,
        };
      }

      if (clearlyNearEnd) {
        streak++;
        if (!bargeInLatched && streak >= confirmHops) {
          bargeInLatched = true;
          return {
            suppressed: false,
            bargeIn: true,
            vadTriggerSource: 'near_end',
            residualDb,
            echoEstimateDb: residualEchoFloorDb,
          };
        }
        return {
          suppressed: !bargeInLatched,
          bargeIn: false,
          vadTriggerSource: 'near_end',
          residualDb,
          echoEstimateDb: residualEchoFloorDb,
        };
      }

      // Quiet uncorrelated residual during playback: gently adapt floor toward ambient residual.
      if (residualDb > -88 && residualDb < minSpeechDb) {
        residualEchoFloorDb = Math.max(-72, residualEchoFloorDb * 0.9 + residualDb * 0.1);
      }
      streak = 0;
      const isEcho = refDb > -65 || !!input.estimate?.removed;
      return {
        suppressed: true,
        bargeIn: false,
        vadTriggerSource: isEcho ? 'self_echo' : 'silence',
        residualDb,
        echoEstimateDb: residualEchoFloorDb,
      };
    },
  };
}

export function feedbackFence() {
  const cues: Cue[] = [];
  return {
    schedule(cue: Cue) {
      cues.push(cue);
      if (cues.length > 32) cues.shift();
    },
    onset(time: number) {
      // Record which playback preceded this detection. A late ASR result must
      // never get compared with audio which started after the caller finished.
      const near = cues.some((c) => c.start <= time && c.end > c.start && c.end + 1.2 >= time);
      const overlap = cues.some((c) => c.start <= time && c.end > c.start && c.end + 0.25 > time);
      return { time, near, overlap };
    },
    assess(
      onset: { time: number; near: boolean; overlap: boolean },
      until: number,
      text: string,
      _final: boolean,
      _lastVoice = onset.time,
      bargeInConfirmed = false,
    ) {
      const speech = tokens(text);
      if (!speech.length) return 'empty';
      // A confirmed near-end double-talk barge-in must NEVER be discarded by a post-ASR timer.
      if (bargeInConfirmed) return 'caller';
      // A previous overlap must never consume an explicit stop command.
      if (speech.length === 1 && /^(para|pare|cancela|espera|pera)$/.test(speech[0])) {
        const same = cues.some(
          (c) => c.start <= onset.time && c.end + 1.2 >= onset.time && tokens(c.text).join(' ') === speech[0],
        );
        return same ? 'playback' : 'caller';
      }
      if (onset.near && (onset.overlap || speech.length > 1)) {
        const rendered = cues.filter((c) => c.start <= until && c.end > c.start && c.end + 1.2 >= onset.time);
        const same = (key: 'text' | 'recognized') =>
          matchesPlayback(speech, tokens(rendered.map((c) => c[key] || c.text).join(' ')));
        if (same('text') || same('recognized')) return 'playback';
      }
      return 'caller';
    },
  };
}
