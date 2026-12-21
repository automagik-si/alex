// Local evaluation only. Supply an authorized speech WAV, never commit the clip.
import { execFileSync } from 'node:child_process';
import { readFileSync } from 'node:fs';
import { createHash } from 'node:crypto';
import assert from 'node:assert/strict';
import { speakerGuard } from '../src/lib/voiceEcho';
const wav = readFileSync(process.argv[2]);
console.log('source sha256', createHash('sha256').update(wav).digest('hex'));
const src = execFileSync(
  'ffmpeg',
  ['-loglevel', 'error', '-i', 'pipe:0', '-ac', '1', '-ar', '24000', '-f', 's16le', 'pipe:1'],
  { input: wav },
);
const voice = new Int16Array(src.buffer, src.byteOffset, src.length / 2);
const size = 24000 * 9;
const render = new Int16Array(size),
  caller = render.slice(),
  echo = render.slice();
render.set(voice);
const original = render.slice();
let prev = 0;
for (let i = 0; i < size; i++) {
  const energy =
    (render[i - 2900] || 0) -
    0.53 * (render[i - 3093] || 0) +
    0.41 * (render[i - 3687] || 0) +
    0.31 * (render[i - 4561] || 0) -
    0.27 * (render[i - 5456] || 0);
  prev = 0.48 * prev + 0.52 * energy;
  echo[i] = Math.round(14500 * Math.tanh((prev * (i < 48000 ? 0.2 : 0.8)) / 14500));
  if (i >= 96000 && i < 161000) caller[i] = Math.round(voice[i - 92000] * 0.58);
}
const mix = echo.map((x, i) => Math.min(32767, Math.max(-32768, x + caller[i])));
const cancel = speakerGuard();
for (let i = 0; i < size; i += 400) cancel(mix.subarray(i, i + 400), render.subarray(i, i + 400));
let before = 0,
  after = 0,
  talk = 0,
  projection = 0,
  power = 0;
for (let i = 48000; i < 161000; i++) {
  const y = mix[i];
  if (i < 96000) {
    before += echo[i] ** 2;
    after += y * y;
  } else {
    talk += caller[i] ** 2;
    projection += y * caller[i];
    power += y * y;
  }
}
const db = (x: number) => Number((10 * Math.log10(x)).toFixed(1));
const result = {
  echoReductionDb: db(before / after),
  callerGainDb: db((projection / talk) ** 2),
  callerCorrelation: +(projection / Math.sqrt(talk * power)).toFixed(3),
};
console.log(result);
assert.deepEqual(render, original);
assert(result.echoReductionDb > 12 && result.callerCorrelation > 0.65 && result.callerGainDb > -5);
