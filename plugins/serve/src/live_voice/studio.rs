//! Negotiated audio I/O for Studio. The existing chat owns inference, history and tools.
//! Bind credentials to individual endpoints before sending any audio.
use super::*;
use reqwest::header::{AUTHORIZATION, HeaderValue};
use std::collections::VecDeque;
use tokio::task::JoinSet;

const RATE: u32 = 24_000;
const HOP: usize = 400;

// An invalid Unicode override must not look like an absent override.
pub(super) fn setting(name: &str) -> Option<String> {
    std::env::var_os(name).map(|v| v.into_string().unwrap_or_default())
}

pub(super) struct Endpoint {
    url: reqwest::Url,
    auth: Option<HeaderValue>,
}

impl Endpoint {
    pub(super) fn new(
        raw: &str,
        base: &str,
        gateway_key: Option<&str>,
        selector: &str,
        read: &impl Fn(&str) -> Option<String>,
    ) -> Option<Self> {
        let url = reqwest::Url::parse(raw).ok()?;
        let mut endpoint = Self { url, auth: None };
        let url = &endpoint.url;
        if !url.username().is_empty()
            || url.password().is_some()
            || !(url.scheme() == "https" || url.scheme() == "http" && endpoint.loopback())
        {
            return None;
        }
        let key = if let Some(name) = read(selector) {
            let name = name.trim();
            // Resolve only the named variable. The gateway resolver has fallback sources.
            if !name.starts_with(|c: char| c.is_ascii_alphabetic() || c == '_')
                || !name.chars().all(|c| c.is_ascii_alphanumeric() || c == '_')
            {
                return None;
            }
            read(name)?
        } else if let Some(key) = gateway_key {
            let gateway = reqwest::Url::parse(base).ok()?;
            if !matches!(gateway.scheme(), "http" | "https")
                || !gateway.username().is_empty()
                || gateway.password().is_some()
            {
                return None;
            }
            if gateway.origin() != url.origin() {
                return Some(endpoint);
            }
            key.to_owned()
        } else {
            return Some(endpoint);
        };
        let key = key.trim();
        if key.is_empty() || !key.bytes().all(|c| c.is_ascii_graphic()) {
            return None;
        }
        let mut header = HeaderValue::from_str(&format!("Bearer {key}")).ok()?;
        header.set_sensitive(true);
        endpoint.auth = Some(header);
        Some(endpoint)
    }

    fn loopback(&self) -> bool {
        matches!(
            self.url.host_str(),
            Some("localhost" | "127.0.0.1" | "[::1]")
        )
    }

    pub(super) fn post(&self, http: &reqwest::Client) -> reqwest::RequestBuilder {
        let request = http.post(self.url.clone());
        match &self.auth {
            Some(header) => request.header(AUTHORIZATION, header.clone()),
            None => request,
        }
    }
}

struct Profile {
    stt: Endpoint,
    tts: Endpoint,
    model: String,
    language: String,
    tts_model: Option<String>,
    voice: Option<String>,
    local: bool,
}

impl Profile {
    fn configured(
        cfg: &LiveVoiceConfig,
        gateway_key: Option<&str>,
        read: impl Fn(&str) -> Option<String>,
    ) -> Option<Self> {
        let endpoint = |url: &Option<String>, selector: &str| {
            Endpoint::new(
                url.as_deref()?,
                &cfg.llm_base_url,
                gateway_key,
                selector,
                &read,
            )
        };
        let stt = endpoint(&cfg.stt_url, "ALEX_LIVE_STT_API_KEY_ENV")?;
        let tts = endpoint(&cfg.tts_url, "ALEX_LIVE_TTS_API_KEY_ENV")?;
        let nonempty = |name: &str| {
            read(name)
                .map(|value| value.trim().to_owned())
                .filter(|value| !value.is_empty())
        };
        let model = nonempty("ALEX_LIVE_STT_MODEL")?;
        let language = nonempty("ALEX_LIVE_LANGUAGE").unwrap_or_else(|| "pt".into());
        if !language
            .chars()
            .all(|c| c.is_ascii_alphanumeric() || c == '-')
            || model.contains(['\r', '\n'])
        {
            return None;
        }
        let local = stt.loopback() && tts.loopback();
        Some(Self {
            stt,
            tts,
            model,
            language,
            local,
            tts_model: nonempty("ALEX_LIVE_TTS_MODEL"),
            voice: nonempty("ALEX_LIVE_TTS_VOICE"),
        })
    }

    fn speech_payload(&self, text: &str) -> Value {
        let Some(model) = &self.tts_model else {
            return json!({"text":text,"language":self.language,"format":"wav"});
        };
        let mut payload =
            json!({"input":text,"model":model,"response_format":"wav","stream":false});
        if let Some(voice) = &self.voice {
            payload["voice"] = json!(voice);
        }
        payload
    }
}

struct Capture {
    vad: Vad,
    pre: VecDeque<i16>,
    speech: Vec<i16>,
    start: u64,
    next: u64,
    overlap: bool,
}

impl Capture {
    fn new(next: u64) -> Self {
        Self {
            vad: Vad::new(VadConfig {
                sample_rate: RATE,
                hang_frames: 28,
                ..Default::default()
            }),
            pre: VecDeque::new(),
            speech: vec![],
            start: 0,
            next,
            overlap: false,
        }
    }

    fn append(
        &mut self,
        samples: &[i16],
        suppressed: bool,
        overlap: bool,
    ) -> Option<(u64, u64, bool, Vec<i16>)> {
        let was_speaking = self.vad.speaking();
        // Suppression affects detection only. The ASR buffer keeps the routed residual.
        self.vad.push(if suppressed { &[0; HOP] } else { samples });
        if !was_speaking && self.vad.speaking() {
            self.start = self.next - self.pre.len() as u64;
            self.overlap = overlap;
            self.speech.extend(self.pre.drain(..));
        }
        self.next += HOP as u64;
        if !was_speaking && !self.vad.speaking() {
            self.pre.extend(samples);
            while self.pre.len() > RATE as usize / 4 {
                self.pre.pop_front();
            }
            return None;
        }
        self.speech.extend_from_slice(samples);
        if self.vad.speaking() && self.speech.len() < RATE as usize * 25 {
            return None;
        }
        let mut at16 = Vec::new();
        Resampler::new(RATE, VAD_SAMPLE_RATE).process_i16(&self.speech, &mut at16);
        let out = (self.start, self.next, self.overlap, at16);
        *self = Self::new(self.next);
        Some(out)
    }
}

async fn recognize(http: &reqwest::Client, profile: &Profile, samples: &[i16]) -> Option<String> {
    let wav = encode_mono_wav_16bit(samples, VAD_SAMPLE_RATE);
    let (content_type, body) = build_stt_multipart(&wav, &profile.model, Some(&profile.language));
    let response = profile
        .stt
        .post(http)
        .header("content-type", content_type)
        .body(body)
        .send()
        .await
        .ok()?;
    if !response.status().is_success() {
        return None;
    }
    let parsed: Value = response.json().await.ok()?;
    Some(parsed["text"].as_str()?.trim().to_owned())
}

async fn speak(http: &reqwest::Client, p: &Profile, text: &str) -> Option<Vec<u8>> {
    let mut response = p
        .tts
        .post(http)
        .json(&p.speech_payload(text))
        .send()
        .await
        .ok()?;
    if !response.status().is_success() {
        return None;
    }
    let mut data = Vec::new();
    while let Some(chunk) = response.chunk().await.ok()? {
        if data.len() + chunk.len() > 8_000_000 {
            return None;
        }
        data.extend_from_slice(&chunk);
    }
    let decoded = wav::parse(&data).ok()?;
    if !(8000..=96000).contains(&decoded.sample_rate)
        || decoded.channels != 1
        || decoded.mono.len() > decoded.sample_rate as usize * 45
    {
        return None;
    }
    let pcm = decoded.to_i16_at(RATE);
    if pcm.len() > RATE as usize * 45 || pcm.iter().all(|s| *s == 0) {
        return None;
    }
    Some(le_from_samples(&pcm))
}

pub(super) async fn run(
    cfg: &LiveVoiceConfig,
    gateway_key: Option<&str>,
    input: mpsc::UnboundedReceiver<Value>,
    out: mpsc::UnboundedSender<Value>,
) {
    let Some(profile) = Profile::configured(cfg, gateway_key, setting) else {
        let _ = out.send(json!({"type":"error","code":"audio_unconfigured"}));
        return;
    };
    serve(profile, input, out).await;
}

async fn serve(
    profile: Profile,
    mut input: mpsc::UnboundedReceiver<Value>,
    out: mpsc::UnboundedSender<Value>,
) {
    ensure_rustls_provider();
    let profile = Arc::new(profile);
    let Ok(http) = live_http_builder().timeout(Duration::from_secs(25)).build() else {
        let _ = out.send(json!({"type":"error","code":"http_unavailable"}));
        return;
    };
    let _ = out.send(json!({"type":"studio.ready","local":profile.local,"sample_rate":RATE}));
    let mut enabled = false;
    let mut capture = Capture::new(0);
    let mut epoch = 0u64;
    let mut last_cue = 0u64;
    let mut asr = JoinSet::new();
    let mut tts = JoinSet::new();
    loop {
        tokio::select! {
            event=input.recv()=>{
                let Some(event)=event else { break };
                match event["type"].as_str().unwrap_or("") {
                    "studio.start" if !enabled && (profile.local || event["allow_remote"]==true) => {
                        enabled=true;
                        let _=out.send(json!({"type":"studio.started"}));
                    }
                    "session.close"=>break,
                    "response.cancel" if enabled=>{
                        epoch+=1;
                        tts=JoinSet::new();
                        if event["reset_input"]==true {
                            capture=Capture::new(0);
                            asr=JoinSet::new();
                        }
                        let _=out.send(json!({"type":"output_audio.cleared","epoch":epoch,"turn_id":last_cue}));
                    }
                    "studio.speak" if enabled && event["epoch"]==epoch=>{
                        let text=event["text"].as_str().unwrap_or("").trim().to_owned();
                        let cue=event["turn_id"].as_u64().unwrap_or(0);
                        if !tts.is_empty() || cue<=last_cue || looks_unspeakable_raw_output(&text) || text.chars().count()>1200 {
                            let _=out.send(json!({"type":"error","code":"invalid_cue","epoch":epoch}));
                            continue;
                        }
                        last_cue=cue;
                        let (p,h)=(profile.clone(),http.clone());
                        tts.spawn(async move {(epoch,cue,speak(&h,&p,&text).await)});
                    }
                    "input_audio.append" if enabled=>{
                        let data=event["audio"].as_str().filter(|v|v.len()<1100).and_then(|v|B64.decode(v).ok());
                        let Some(data)=data.filter(|bytes| bytes.len()==HOP*2 && event["offset"]==capture.next) else {
                            let _=out.send(json!({"type":"error","code":"capture_gap"}));
                            break;
                        };
                        if let Some((start,end,overlap,pcm))=capture.append(&samples_from_le(&data),event["suppressed"]==true,event["overlap"]==true){
                            if !asr.is_empty(){
                                let _=out.send(json!({"type":"error","code":"asr_backlog"}));
                                break;
                            }
                            let (p,h)=(profile.clone(),http.clone());
                            asr.spawn(async move {(start,end,overlap,recognize(&h,&p,&pcm).await)});
                        }
                    }
                    _=>{let _=out.send(json!({"type":"error","code":"unexpected_event"}));}
                }
            }
            Some(result)=asr.join_next(), if !asr.is_empty()=>{
                match result {
                    Ok((start,end,overlap,Some(text)))=>{
                        let _=out.send(json!({"type":"input_transcript.added","text":text,"epoch":epoch,
                            "s_start":start,"s_end":end,"overlap":overlap}));
                    }
                    Err(e) if e.is_cancelled()=>{}
                    _=>{let _=out.send(json!({"type":"error","code":"asr_failed"}));}
                }
            }
            Some(result)=tts.join_next(), if !tts.is_empty()=>{
                match result {
                    Ok((tag,cue,Some(pcm))) if tag==epoch=>{
                        for (seq,chunk) in pcm.chunks(4800).enumerate(){
                            if out.send(json!({"type":"output_audio.delta","epoch":tag,"turn_id":cue,
                                "seq":seq,"audio":B64.encode(chunk),"sample_rate":RATE})).is_err(){return;}
                        }
                        let _=out.send(json!({"type":"turn.done","epoch":tag,"turn_id":cue,"samples":pcm.len()/2}));
                    }
                    Ok((tag,_,_)) if tag!=epoch=>{}
                    Err(e) if e.is_cancelled()=>{}
                    _=>{let _=out.send(json!({"type":"error","code":"tts_failed","epoch":epoch}));}
                }
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn onset_keeps_leading_audio_and_suppressed_echo_cannot_open_a_turn() {
        let mut capture = Capture::new(0);
        for _ in 0..18 {
            assert!(capture.append(&[6000; HOP], true, true).is_none());
        }
        assert!(!capture.vad.speaking());
        for _ in 0..9 {
            assert!(capture.append(&[2000; HOP], false, true).is_none());
        }
        let (start, end, overlap, pcm) = (0..50)
            .find_map(|_| capture.append(&[0; HOP], false, false))
            .unwrap();
        assert!(start < 18 * HOP as u64 && end > 27 * HOP as u64 && overlap);
        assert!(pcm.iter().filter(|s| **s == 2000).count() > 2000);
    }
}

#[cfg(test)]
mod transport {
    use super::*;

    #[tokio::test]
    async fn studio_sends_only_approved_audio_and_keeps_chat_as_single_owner() {
        let origin = super::super::tests::spawn_mock_http_server(|header, body| {
            assert!(!header.to_lowercase().contains("authorization:"));
            if header.starts_with("POST /asr ") {
                assert!(body.windows(4).any(|b| b == b"RIFF"));
                assert!(String::from_utf8_lossy(&body).contains("name=\"language\"\r\n\r\npt"));
                return (200, "application/json", br#"{"text":"example"}"#.to_vec());
            }
            assert!(header.starts_with("POST /say "));
            (200, "audio/wav", encode_mono_wav_16bit(&[512; 3000], RATE))
        })
        .await;
        let p = Profile {
            stt: Endpoint::new(&format!("{origin}/asr"), &origin, None, "unused", &|_| None)
                .unwrap(),
            tts: Endpoint::new(&format!("{origin}/say"), &origin, None, "unused", &|_| None)
                .unwrap(),
            voice: None,
            tts_model: None,
            model: "fixture".into(),
            language: "pt".into(),
            local: false,
        };
        let (tx, rx) = mpsc::unbounded_channel();
        let (out, mut events) = mpsc::unbounded_channel();
        let task = tokio::spawn(serve(p, rx, out));
        tokio::time::timeout(Duration::from_secs(5), async {
            assert_eq!(events.recv().await.unwrap()["type"], "studio.ready");
            tx.send(json!({"type":"studio.start","allow_remote":false}))
                .unwrap();
            assert_eq!(events.recv().await.unwrap()["type"], "error");
            tx.send(json!({"type":"studio.start","allow_remote":true}))
                .unwrap();
            assert_eq!(events.recv().await.unwrap()["type"], "studio.started");
            for i in 0..60 {
                let audio = le_from_samples(&[if i < 18 { 1000 } else { 0 }; HOP]);
                tx.send(
                    json!({"type":"input_audio.append","offset":i*HOP,"audio":B64.encode(audio)}),
                )
                .unwrap();
            }
            assert_eq!(events.recv().await.unwrap()["text"], "example");
            tx.send(json!({"type":"studio.speak","turn_id":1,"epoch":0,"text":"test"}))
                .unwrap();
            for i in 0..2 {
                let delta = events.recv().await.unwrap();
                assert_eq!(delta["type"], "output_audio.delta");
                assert_eq!(delta["seq"], i);
                assert_eq!(delta["turn_id"], 1);
            }
            assert_eq!(events.recv().await.unwrap()["samples"], 3000);
            tx.send(json!({"type":"response.cancel","reset_input":true}))
                .unwrap();
            assert_eq!(events.recv().await.unwrap()["epoch"], 1);
            tx.send(json!({"type":"input_audio.append","offset":400,"audio":B64.encode([0;800])}))
                .unwrap();
            assert_eq!(events.recv().await.unwrap()["code"], "capture_gap");
            task.await.unwrap();
        })
        .await
        .unwrap();
    }
}

#[cfg(test)]
mod gateway_tests {
    use super::super::tests::spawn_mock_http_server;
    use super::*;

    fn config(base: &str, stt: &str, tts: &str) -> LiveVoiceConfig {
        LiveVoiceConfig {
            llm_base_url: format!("{base}/v1"),
            llm_model: "fixture".into(),
            api_key_env: None,
            allow_unauthenticated: true,
            tts_url: Some(format!("{tts}/speech")),
            stt_url: Some(format!("{stt}/transcriptions")),
            stt_model: "fixture".into(),
            voice_dir: None,
            output_sample_rate: RATE,
        }
    }

    fn profile(cfg: &LiveVoiceConfig, env: &[(&str, &str)]) -> Option<Profile> {
        Profile::configured(cfg, Some("gateway-test"), |name| {
            if name == "ALEX_LIVE_STT_MODEL" {
                return Some("fixture".into());
            }
            env.iter()
                .find(|(k, _)| *k == name)
                .map(|(_, v)| v.to_string())
        })
    }

    fn has_header(head: &str, name: &str, expected: &str) -> bool {
        head.lines().any(|line| {
            line.split_once(':')
                .is_some_and(|(k, v)| k.eq_ignore_ascii_case(name) && v.trim() == expected)
        })
    }

    async fn mock(expected: Option<&'static str>) -> String {
        spawn_mock_http_server(move |head,body| {
            assert!(has_header(&head,"user-agent","alex-live-voice/0.5"));
            match expected {
                Some(value)=>assert!(has_header(&head,"authorization",value)),
                None=>assert!(!head.to_ascii_lowercase().contains("authorization:")),
            }
            if head.starts_with("POST /transcriptions ") {
                return (200,"application/json",br#"{"text":"heard"}"#.to_vec());
            }
            assert!(head.starts_with("POST /speech "));
            let payload:Value=serde_json::from_slice(&body).unwrap();
            assert!(payload==json!({"input":"test","model":"speech","voice":"alto","response_format":"wav","stream":false}));
            (200,"audio/wav",encode_mono_wav_16bit(&[250;400],RATE))
        }).await
    }

    async fn check(http: &reqwest::Client, cfg: &LiveVoiceConfig, overrides: &[(&str, &str)]) {
        let mut vars = vec![
            ("ALEX_LIVE_TTS_MODEL", "speech"),
            ("ALEX_LIVE_TTS_VOICE", "  alto "),
        ];
        vars.extend_from_slice(overrides);
        let p = profile(cfg, &vars).unwrap();
        assert!(recognize(http, &p, &[10; 100]).await.as_deref() == Some("heard"));
        assert!(speak(http, &p, "test").await.is_some());
    }

    #[tokio::test]
    async fn audio_auth_is_scoped_per_request_and_voice_reaches_the_wire() {
        ensure_rustls_provider();
        let http = live_http_builder()
            .timeout(Duration::from_secs(3))
            .build()
            .unwrap();
        let gateway = mock(Some("Bearer gateway-test")).await;
        let other = mock(None).await;
        check(&http, &config(&gateway, &gateway, &other), &[]).await;
        check(&http, &config(&gateway, &other, &gateway), &[]).await;
        let stt = mock(Some("Bearer input-test")).await;
        let tts = mock(Some("Bearer output-test")).await;
        check(
            &http,
            &config(&gateway, &stt, &tts),
            &[
                ("ALEX_LIVE_STT_API_KEY_ENV", "INPUT_KEY"),
                ("INPUT_KEY", "input-test"),
                ("ALEX_LIVE_TTS_API_KEY_ENV", "OUTPUT_KEY"),
                ("OUTPUT_KEY", "output-test"),
            ],
        )
        .await;
    }

    #[test]
    fn only_matching_scheme_host_and_effective_port_inherit_authorization() {
        let endpoint = |url| {
            Endpoint::new(
                url,
                "https://localhost/v1",
                Some("fixture"),
                "unused",
                &|_| None,
            )
        };
        assert!(
            endpoint("https://LOCALHOST:443/audio")
                .unwrap()
                .auth
                .unwrap()
                .is_sensitive()
        );
        for url in [
            "http://localhost/audio",
            "https://127.0.0.1/audio",
            "https://localhost:8443/audio",
        ] {
            assert!(endpoint(url).unwrap().auth.is_none());
        }
        assert!(endpoint("https://user@localhost/audio").is_none());
    }

    #[test]
    fn invalid_explicit_key_cannot_fall_back_to_gateway_or_anonymous_access() {
        let base = "https://localhost";
        let cfg = config(base, base, base);
        for selector in ["ALEX_LIVE_STT_API_KEY_ENV", "ALEX_LIVE_TTS_API_KEY_ENV"] {
            assert!(profile(&cfg, &[(selector, "")]).is_none());
            assert!(profile(&cfg, &[(selector, "missing")]).is_none());
            assert!(
                profile(
                    &cfg,
                    &[(selector, "invalid name"), ("invalid name", "test")]
                )
                .is_none()
            );
            assert!(profile(&cfg, &[(selector, "KEY"), ("KEY", "  ")]).is_none());
            assert!(profile(&cfg, &[(selector, "KEY"), ("KEY", "bad\nvalue")]).is_none());
        }
    }

    #[test]
    fn missing_voice_is_omitted_and_native_payload_stays_unchanged() {
        let base = "https://localhost";
        let cfg = config(base, base, base);
        for voice in [None, Some("   ")] {
            let mut env = vec![("ALEX_LIVE_TTS_MODEL", "speech")];
            if let Some(value) = voice {
                env.push(("ALEX_LIVE_TTS_VOICE", value));
            }
            let payload = profile(&cfg, &env).unwrap().speech_payload("test");
            assert!(payload.get("voice").is_none());
        }
        let native = profile(&cfg, &[("ALEX_LIVE_TTS_VOICE", "alto")]).unwrap();
        assert_eq!(
            native.speech_payload("test"),
            json!({"text":"test","language":"pt","format":"wav"})
        );
    }
}
