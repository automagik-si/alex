# Voice in Alex Studio

## Test a microphone locally

Start the web app with `bun run dev` in `apps/web`. Open `http://127.0.0.1:5177/?voice=mic` from a secure browser context. This link opens the existing VoiceStage with the microphone closed. The local test skips the voice socket. Other Studio services may still load their normal data.

1. Choose **Gravar teste local**. Say a short phrase.
2. Choose **Testar eco**. A single copy of up to five seconds plays at the configured device volume. Leave the microphone open. Then try speaking over the playback. No live monitor connects mic to speakers.
3. Choose **Ouvir trecho**. Capture pauses. Compare **Microfone**, **Após filtro** and **Referência** over the same window. The reference is the application output before the device and room. If the reference never reached the microphone, this cannot establish acoustic cancellation.
4. **Avançado** shows reported device processing and a switch for reference subtraction. Compare the same incoming waveform on the first two tracks. Browser preferences request echo cancellation, noise suppression and automatic gain control off. Hardware or system processing can still occur.
5. **Descartar e voltar** drops the review and resumes capture. **Salvar no dispositivo** downloads a local ZIP. Only record with permission.

## Connect live speech

Run the matching `alex-serve app-server` with a private runtime directory. Set the following in the server environment before startup. Keep credentials and voice references server-side.

| Setting | Purpose |
| --- | --- |
| `ALEX_LIVE_LLM_URL` | Optional voice gateway base URL. Defaults to the configured model base URL |
| `ALEX_LIVE_STT_URL` | Full multipart transcription URL accepting a mono 16 kHz WAV, model and language, returning JSON with text |
| `ALEX_LIVE_STT_MODEL` | Required transcription model |
| `ALEX_LIVE_STT_API_KEY_ENV` | Optional name of the server environment variable containing the transcription key |
| `ALEX_LIVE_TTS_URL` | Full synthesis URL accepting text, language and WAV format. Speech endpoints must be explicitly configured, including for older clients |
| `ALEX_LIVE_TTS_MODEL` | Optional. Selects the OpenAI-compatible input, model, response_format and stream fields |
| `ALEX_LIVE_TTS_VOICE` | Optional voice ID for the OpenAI-compatible synthesis model. Whitespace is trimmed. Empty values omit the voice field |
| `ALEX_LIVE_TTS_API_KEY_ENV` | Optional name of the server environment variable containing the synthesis key |
| `ALEX_LIVE_LANGUAGE` | Language code, default pt |

For a shared gateway, set the full audio URLs by appending `/audio/transcriptions` and `/audio/speech` to the model base path. Studio accepts HTTPS or loopback HTTP. Loopback describes the next hop only. A tunnel may forward audio to a remote service. The client sends `alex-live-voice/0.5` as its User-Agent and refuses redirects.

Studio selects authorization separately for each endpoint before capture.

- An explicit key selector takes precedence. Set the selector to a variable name such as `VOICE_INPUT_KEY`. Keep its value in the server's secret store. A blank or invalid selector, missing variable or unusable key prevents session startup. There is no fallback for a broken override.
- With no selector, Studio reuses the resolved gateway bearer only when scheme, hostname and effective port match the model base URL. Paths may differ. Other origins receive no authorization header. Configure a dedicated key selector if another origin requires authentication.
- Legacy live transcription uses the same endpoint and authorization rules. Use HTTPS for any non-loopback transcription service. The optional voice ID applies only to Studio synthesis when `ALEX_LIVE_TTS_MODEL` is set. The native speech payload stays unchanged.

Point Vite's `ALEX_RUNTIME_URL` at the local daemon HTTP origin and `ALEX_TOKEN_FILE` at its token file. Use the same runtime directory for the chat bridge via `ALEX_LIVE_RUNTIME_DIR`. Open **Conversa por voz** in chat and start explicitly. Remote profiles require opt-in. Failure leaves retry and text available. The existing chat handles each accepted transcript, its history, tools and streamed reply. Standard chat persistence applies to transcripts. There is no device synthesis fallback.

## Timing and review

The worklet captures 400 samples per hop at 24 kHz. Mic and speaker tap share the render clock. Application echo subtraction precedes the outgoing stream. Bypassing subtraction keeps the overlap guard. The server evaluates 20 ms energy frames and buffers up to 250 ms before detection. Recognition follows 560 ms of quiet or the utterance limit. Automatic interruption waits for transcription. The manual interrupt clears playback locally, increments the epoch and resets pending input. Only fully completed sentences feed the immediate next request after interruption. This cannot locate an exact word within a cut sentence.

Live review is opt-in. Up to 30 seconds of aligned PCM stay in memory until mute, discard or exit. A review pauses capture and retains its snapshot until dismissed. Votes live in the current page. Replay uses captured samples and never calls synthesis. A saved ZIP contains three mono PCM16 WAVs and a one-line `manifest.jsonl` with SHA-256 per complete file, half-open sample ranges, device settings, filter switches, available cue ranges and matching ratings. The routed track precedes VAD segmentation and 16 kHz conversion. A gap terminates capture. All training, cloning, redistribution and publication flags are false. No automatic dataset writes.

A completed buffer indicates browser render completion. No measurement establishes physical delivery. Full replay receipts, word alignment, independent speech verification, trained background denoising and a permissioned guided sandbox remain open. Keep the previous previews available until real-device parity is reviewed. To leave this experiment close the stage and use chat. Roll back the web and serve builds together.

## Checks

From the repository root run `cargo test --locked -p alex-serve -p alex-voice --lib`. From `apps/web` run `bun test scripts/test-live-voice.test.tsx scripts/test-arena.test.tsx` and `bun run build`.

For the controlled echo test run `bun scripts/measure-echo.ts /path/to/authorized-speech.wav` with ffmpeg installed. Use a 6–9 second speech clip. Record the input hash. The test adds simulated multipath reflections, raises coupling and overlaps a delayed excerpt. Check reduction above 12 dB, caller gain above −5 dB, correlation above 0.65 and identical speaker samples. This test cannot validate a specific microphone, headset, noise source or live model.
