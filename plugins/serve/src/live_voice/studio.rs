//! Negotiated audio I/O for Studio. The existing chat owns inference, history and tools.
//! Never start a parallel voice brain or pass its credentials to audio services.
use super::*;
use std::collections::VecDeque;
use tokio::task::JoinSet;

const RATE: u32 = 24_000;
const HOP: usize = 400;

struct Profile {
    stt: String,
    tts: String,
    model: String,
    language: String,
    local: bool,
}

impl Profile {
    fn configured(cfg: &LiveVoiceConfig) -> Option<Self> {
        let stt = cfg.stt_url.clone()?;
        let tts = cfg.tts_url.clone()?;
        let model = env_non_empty("ALEX_LIVE_STT_MODEL")?;
        let language = env_non_empty("ALEX_LIVE_LANGUAGE").unwrap_or_else(|| "pt".into());
        if !language
            .chars()
            .all(|c| c.is_ascii_alphanumeric() || c == '-')
            || model.contains(['\r', '\n'])
        {
            return None;
        }
        let mut local = true;
        for url in [&stt, &tts] {
            let parsed = reqwest::Url::parse(url).ok()?;
            let loopback = matches!(parsed.host_str()?, "localhost" | "127.0.0.1" | "[::1]");
            if !(parsed.scheme() == "https" || loopback && parsed.scheme() == "http") {
                return None;
            }
            local &= loopback;
        }
        Some(Self {
            stt,
            tts,
            model,
            language,
            local,
        })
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
    let response = http
        .post(&profile.stt)
        .header("content-type", content_type)
        .body(body)
        .send()
        .await
        .ok()?
        .error_for_status()
        .ok()?;
    let parsed: Value = response.json().await.ok()?;
    Some(parsed["text"].as_str()?.trim().to_owned())
}

async fn speak(http: &reqwest::Client, p: &Profile, text: &str) -> Option<Vec<u8>> {
    let mut payload = json!({"text":text,"language":p.language,"format":"wav"});
    if let Some(model) = env_non_empty("ALEX_LIVE_TTS_MODEL") {
        payload = json!({"input":text,"model":model,"response_format":"wav","stream":false});
    }
    let mut response = http
        .post(&p.tts)
        .json(&payload)
        .send()
        .await
        .ok()?
        .error_for_status()
        .ok()?;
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
    input: mpsc::UnboundedReceiver<Value>,
    out: mpsc::UnboundedSender<Value>,
) {
    let Some(profile) = Profile::configured(cfg) else {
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
    let Ok(http) = reqwest::Client::builder()
        .redirect(reqwest::redirect::Policy::none())
        .timeout(Duration::from_secs(25))
        .build()
    else {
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
            stt: format!("{origin}/asr"),
            tts: format!("{origin}/say"),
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
