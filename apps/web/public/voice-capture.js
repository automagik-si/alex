// Two inputs on the output clock. Never route microphone samples to the speaker.
class VoiceCapture extends AudioWorkletProcessor {
  constructor() {
    super();
    this.mic = new Int16Array(400);
    this.ref = new Int16Array(400);
    this.at = 0;
  }
  process(inputs, outputs) {
    const mic = inputs[0]?.[0],
      ref = inputs[1]?.[0];
    for (let i = 0; i < outputs[0][0].length; i++) {
      this.mic[this.at] = Math.min(32767, Math.max(-32768, Math.round((mic?.[i] ?? 0) * 32768)));
      this.ref[this.at++] = Math.min(32767, Math.max(-32768, Math.round((ref?.[i] ?? 0) * 32768)));
      if (this.at === 400) {
        this.port.postMessage({ mic: this.mic, ref: this.ref, end: currentFrame + i + 1 }, [
          this.mic.buffer,
          this.ref.buffer,
        ]);
        this.at = 0;
        this.mic = new Int16Array(400);
        this.ref = new Int16Array(400);
      }
    }
    return true;
  }
}
registerProcessor('alex-voice-capture', VoiceCapture);
