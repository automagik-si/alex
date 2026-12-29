//! Durable media sidecars (council/30, Astra brain:36/111): PCM leaves the JSON journal for a
//! content-addressed blob store on the state volume, `<state>/media/<sha256>`.
//!
//! * **Order.** A segment's bytes go to a temp file in `media/`, which is fsynced, renamed to
//!   `<sha256>`, and then `media/` itself is fsynced. Only after all of that succeeds is the
//!   `media_stored` reference appended to the journal. A crash in between leaves an orphan
//!   blob (tolerated: it is never referenced) and never a dangling reference. A failed or
//!   uncertain write yields a fault and no reference.
//! * **Off the hot path.** Blob I/O runs on its own thread behind a bounded queue. A full
//!   queue drops the segment's durability (a fault, no reference); it never blocks the pump
//!   or the wire, which still carries base64 to the speaker.
//! * **Append-only.** Nothing in the journal is rewritten and nothing is collected here; the
//!   journaled chunk copies simply stop carrying PCM. Old records with inline base64 remain
//!   readable by `resolve`.

use std::collections::HashMap;
use std::io::{Read, Write};
use std::path::{Path, PathBuf};

use alex_protocol::{Envelope, Event, MEDIA_REF_FORMAT};
use sha2::{Digest, Sha256};
use tokio::sync::mpsc;

/// A segment is cut when it holds this many bytes (about 0.68 s at 24 kHz), or at the end of
/// its response / stream.
pub const SEGMENT_BYTES: usize = 32 * 1024;
const QUEUE: usize = 64;

fn hex(bytes: &[u8]) -> String {
    bytes.iter().map(|b| format!("{b:02x}")).collect()
}

/// `ALEX_MEDIA` (or legacy `RTH_MEDIA`), else `media/` next to the journal.
pub fn default_dir(journal: &Path) -> PathBuf {
    match std::env::var_os("ALEX_MEDIA").or_else(|| std::env::var_os("RTH_MEDIA")) {
        Some(p) if !p.is_empty() => PathBuf::from(p),
        _ => journal.parent().unwrap_or(Path::new(".")).join("media"),
    }
}

/// Validated raw PNG image metadata + content-addressed blob reference.
/// Strictly raw `image/png` — NEVER transcoded to WebP or downscaled through a sidecar.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct StoredPng {
    pub sha256: String,
    pub bytes: u64,
    pub width: u32,
    pub height: u32,
    /// Relative path inside state dir (`media/<sha256>.png`) when stored on disk.
    pub path: Option<String>,
    pub raw_png: Vec<u8>,
}

impl StoredPng {
    /// Validate raw PNG bytes without writing to disk.
    pub fn from_bytes(raw_png: Vec<u8>) -> Result<Self, String> {
        let (width, height) = parse_png_dimensions(&raw_png)?;
        let sha256 = hex(&Sha256::digest(&raw_png));
        let bytes = raw_png.len() as u64;
        Ok(Self { sha256, bytes, width, height, path: None, raw_png })
    }

    /// Encode the verbatim PNG bytes as a `data:image/png;base64,...` URI for OpenAI `image_url`.
    pub fn to_data_url(&self) -> String {
        use base64::Engine;
        format!("data:image/png;base64,{}", base64::engine::general_purpose::STANDARD.encode(&self.raw_png))
    }
}

/// Validate exact PNG signature + IHDR chunk and return `(width, height)`.
/// Explicitly rejects WebP, JPEG, or malformed payloads so native PNG fidelity is enforced.
pub fn parse_png_dimensions(bytes: &[u8]) -> Result<(u32, u32), String> {
    const PNG_SIG: [u8; 8] = [0x89, b'P', b'N', b'G', 0x0D, 0x0A, 0x1A, 0x0A];
    if bytes.len() >= 12 && &bytes[0..4] == b"RIFF" && &bytes[8..12] == b"WEBP" {
        return Err("refused WebP payload: Alex native vision requires raw lossless PNG (zero WebP transcoding)".into());
    }
    if bytes.len() < 24 || bytes[0..8] != PNG_SIG {
        return Err(format!("invalid PNG signature ({} bytes)", bytes.len()));
    }
    if &bytes[12..16] != b"IHDR" {
        return Err("malformed PNG: missing IHDR chunk".into());
    }
    let width = u32::from_be_bytes([bytes[16], bytes[17], bytes[18], bytes[19]]);
    let height = u32::from_be_bytes([bytes[20], bytes[21], bytes[22], bytes[23]]);
    if width == 0 || height == 0 {
        return Err(format!("invalid PNG dimensions {width}x{height}"));
    }
    Ok((width, height))
}

/// The blob store. `put` returns only after the blob and its directory entry are durable.
pub struct Store {
    dir: PathBuf,
}

impl Store {
    /// Create `media/` if needed and make its own entry durable (fsync the parent).
    pub fn open(dir: &Path) -> std::io::Result<Self> {
        if !dir.exists() {
            std::fs::create_dir_all(dir)?;
            if let Some(parent) = dir.parent() {
                std::fs::File::open(parent)?.sync_all()?;
            }
        }
        Ok(Store { dir: dir.to_path_buf() })
    }

    pub fn path_of(&self, sha256: &str) -> PathBuf {
        self.dir.join(sha256)
    }

    pub fn png_path_of(&self, sha256: &str) -> PathBuf {
        self.dir.join(format!("{sha256}.png"))
    }

    /// Store raw PNG bytes content-addressed (`media/<sha256>.png`) with atomic fsync + rename.
    /// Rejects WebP or non-PNG inputs so visual QC frames stay bit-identical to rendered PNGs.
    pub fn put_png(&self, bytes: &[u8]) -> std::io::Result<StoredPng> {
        let mut png = StoredPng::from_bytes(bytes.to_vec()).map_err(|e| std::io::Error::new(std::io::ErrorKind::InvalidData, e))?;
        let final_path = self.png_path_of(&png.sha256);
        if verify(&final_path, &png.sha256, png.bytes) != Resolution::Ok {
            let tmp = self.dir.join(format!(".tmp-{}-{}.png", png.sha256, std::process::id()));
            {
                let mut f = std::fs::File::create(&tmp)?;
                f.write_all(bytes)?;
                f.sync_all()?;
            }
            std::fs::rename(&tmp, &final_path)?;
            std::fs::File::open(&self.dir)?.sync_all()?;
        }
        png.path = Some(format!("media/{}.png", png.sha256));
        Ok(png)
    }

    /// Store `bytes` content-addressed. An existing blob with the right length and hash is
    /// reused; a damaged one is replaced through the same temp+rename path.
    pub fn put(&self, bytes: &[u8]) -> std::io::Result<String> {
        let sha = hex(&Sha256::digest(bytes));
        let final_path = self.path_of(&sha);
        if verify(&final_path, &sha, bytes.len() as u64) == Resolution::Ok {
            return Ok(sha);
        }
        let tmp = self.dir.join(format!(".tmp-{sha}-{}", std::process::id()));
        {
            let mut f = std::fs::File::create(&tmp)?;
            f.write_all(bytes)?;
            f.sync_all()?;
        }
        std::fs::rename(&tmp, &final_path)?;
        std::fs::File::open(&self.dir)?.sync_all()?;
        Ok(sha)
    }
}

/// How a reference resolves against the store.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Resolution {
    Ok,
    Missing,
    /// Present but shorter or longer than the reference says.
    WrongLength { got: u64 },
    WrongHash { got: String },
}

pub fn verify(path: &Path, sha256: &str, bytes: u64) -> Resolution {
    let Ok(mut f) = std::fs::File::open(path) else { return Resolution::Missing };
    let mut data = Vec::new();
    if f.read_to_end(&mut data).is_err() {
        return Resolution::Missing;
    }
    if data.len() as u64 != bytes {
        return Resolution::WrongLength { got: data.len() as u64 };
    }
    let got = hex(&Sha256::digest(&data));
    if got != sha256 { Resolution::WrongHash { got } } else { Resolution::Ok }
}

/// Where one chunk's PCM is, for a reader of the journal.
#[derive(Debug, Clone, PartialEq, Eq)]
#[cfg_attr(not(test), allow(dead_code))]
pub enum ChunkPcm {
    /// An older record with base64 still inline.
    Inline(Vec<u8>),
    /// Covered by a `media_stored` reference whose blob verified; the chunk's bytes.
    Stored(Vec<u8>),
    /// Covered by a reference whose blob is missing, truncated or damaged.
    Damaged(Resolution),
    /// No reference covers it: never made durable (crash or write failure).
    NotDurable,
}

/// Resolve every `agent_audio` / `user_audio` chunk in `records` (journal order) against
/// the store at `state_dir`. Keyed by (stream, chunk).
#[cfg_attr(not(test), allow(dead_code))]
pub fn resolve(records: &[Envelope], state_dir: &Path) -> Vec<((String, u64), ChunkPcm)> {
    use base64::Engine;
    // (media, stream) -> [(chunk_first, chunk_last, sample_start, sha, bytes, path)]
    #[allow(clippy::type_complexity)]
    let mut refs: HashMap<String, Vec<(u64, u64, u64, String, u64, String)>> = HashMap::new();
    for env in records {
        if let Event::MediaStored { media, response_id, stream_id, chunk_first, chunk_last, sample_start, sha256, bytes, path, .. } = &env.event {
            let key = format!("{media}:{}", response_id.as_deref().or(stream_id.as_deref()).unwrap_or(""));
            refs.entry(key).or_default().push((*chunk_first, *chunk_last, *sample_start, sha256.clone(), *bytes, path.clone()));
        }
    }
    let mut blobs: HashMap<String, Result<Vec<u8>, Resolution>> = HashMap::new();
    let mut out = Vec::new();
    for env in records {
        let (key, chunk, offset, data, digest_len) = match &env.event {
            Event::AgentAudio { response_id, chunk, sample_offset, data, .. } => (format!("agent_audio:{response_id}"), *chunk, *sample_offset, data, None),
            Event::UserAudio { stream_id, chunk, sample_offset, data, digest, .. } => {
                (format!("user_audio:{stream_id}"), *chunk, *sample_offset, data, digest.as_ref().map(|d| d.bytes))
            }
            _ => continue,
        };
        if !data.is_empty() {
            let pcm = base64::engine::general_purpose::STANDARD.decode(data.as_bytes()).unwrap_or_default();
            out.push(((key, chunk), ChunkPcm::Inline(pcm)));
            continue;
        }
        let found = refs.get(&key).and_then(|v| v.iter().find(|(a, b, ..)| (*a..=*b).contains(&chunk)));
        let pcm = match found {
            None => ChunkPcm::NotDurable,
            Some((_, _, start, sha, bytes, path)) => {
                let blob = blobs.entry(sha.clone()).or_insert_with(|| {
                    let p = state_dir.join(path);
                    match verify(&p, sha, *bytes) {
                        Resolution::Ok => std::fs::read(&p).map_err(|_| Resolution::Missing),
                        bad => Err(bad),
                    }
                });
                match blob {
                    Err(bad) => ChunkPcm::Damaged(bad.clone()),
                    Ok(b) => {
                        let from = ((offset - start) * 2) as usize;
                        let len = digest_len.map(|n| n as usize).unwrap_or_else(|| chunk_len(records, &key, chunk, b.len() - from.min(b.len())));
                        ChunkPcm::Stored(b.get(from..from + len).map(<[u8]>::to_vec).unwrap_or_default())
                    }
                }
            }
        };
        out.push(((key, chunk), pcm));
    }
    out
}

/// An agent chunk's length is the distance to the next chunk's offset (or the rest).
#[cfg_attr(not(test), allow(dead_code))]
fn chunk_len(records: &[Envelope], key: &str, chunk: u64, rest: usize) -> usize {
    let next = records.iter().find_map(|e| match &e.event {
        Event::AgentAudio { response_id, chunk: c, sample_offset, .. } if format!("agent_audio:{response_id}") == key && *c == chunk + 1 => Some(*sample_offset),
        _ => None,
    });
    let this = records.iter().find_map(|e| match &e.event {
        Event::AgentAudio { response_id, chunk: c, sample_offset, .. } if format!("agent_audio:{response_id}") == key && *c == chunk => Some(*sample_offset),
        _ => None,
    });
    match (this, next) {
        (Some(a), Some(b)) => ((b - a) * 2) as usize,
        _ => rest,
    }
}

/// One stream's buffered, not yet durable PCM.
#[derive(Debug, Clone)]
pub struct Segment {
    pub media: &'static str,
    pub response_id: Option<String>,
    pub stream_id: Option<String>,
    pub sample_rate: u32,
    pub chunk_first: u64,
    pub chunk_last: u64,
    pub sample_start: u64,
    pub sample_end: u64,
    pub first_event: String,
    pub last_event: String,
    pub t_ns_first: u64,
    pub t_ns_last: u64,
    pub pcm: Vec<u8>,
}

impl Segment {
    fn key(&self) -> String {
        format!("{}:{}", self.media, self.response_id.as_deref().or(self.stream_id.as_deref()).unwrap_or(""))
    }
}

/// Collects chunks per stream and cuts segments.
#[derive(Default)]
pub struct Segmenter {
    open: HashMap<String, Segment>,
}

/// One chunk to add.
pub struct Chunk<'a> {
    pub media: &'static str,
    pub stream: &'a str,
    pub sample_rate: u32,
    pub chunk: u64,
    pub sample_offset: u64,
    pub event: &'a str,
    pub t_ns: u64,
    pub pcm: &'a [u8],
}

impl Segmenter {
    /// Add a chunk; returns segments that are complete (full, or broken by a gap or a rate
    /// change, so a segment's sample interval is always contiguous).
    pub fn push(&mut self, c: Chunk<'_>) -> Vec<Segment> {
        let key = format!("{}:{}", c.media, c.stream);
        let mut out = Vec::new();
        if let Some(seg) = self.open.get(&key)
            && (seg.sample_end != c.sample_offset || seg.sample_rate != c.sample_rate || seg.chunk_last + 1 != c.chunk)
        {
            out.push(self.open.remove(&key).unwrap());
        }
        let seg = self.open.entry(key.clone()).or_insert_with(|| Segment {
            media: c.media,
            response_id: (c.media == "agent_audio").then(|| c.stream.to_string()),
            stream_id: (c.media == "user_audio").then(|| c.stream.to_string()),
            sample_rate: c.sample_rate,
            chunk_first: c.chunk,
            chunk_last: c.chunk,
            sample_start: c.sample_offset,
            sample_end: c.sample_offset,
            first_event: c.event.to_string(),
            last_event: c.event.to_string(),
            t_ns_first: c.t_ns,
            t_ns_last: c.t_ns,
            pcm: Vec::new(),
        });
        seg.chunk_last = c.chunk;
        seg.sample_end = c.sample_offset + (c.pcm.len() / 2) as u64;
        seg.last_event = c.event.to_string();
        seg.t_ns_last = c.t_ns;
        seg.pcm.extend_from_slice(c.pcm);
        if seg.pcm.len() >= SEGMENT_BYTES {
            out.push(self.open.remove(&key).unwrap());
        }
        out
    }

    /// The stream ended: its last segment, if any.
    pub fn finish(&mut self, media: &str, stream: &str) -> Option<Segment> {
        self.open.remove(&format!("{media}:{stream}"))
    }
}

/// Fault injection for the crash window between a durable blob and its reference.
pub fn crash_after_blob() -> bool {
    std::env::var("RTH_AGENTD_CRASH_AFTER").is_ok_and(|v| v == "media_blob_written")
}

/// The result of storing one segment, for the runtime to turn into `media_stored` (or a fault).
pub enum Stored {
    Durable { seg: Segment, sha256: String, bytes: u64, path: String },
    Failed { seg_key: String, chunks: (u64, u64), why: String },
}

impl Stored {
    pub fn event(seg: &Segment, sha256: &str, bytes: u64, path: &str, clock: &str) -> Event {
        Event::MediaStored {
            ref_format: MEDIA_REF_FORMAT.into(),
            media: seg.media.into(),
            response_id: seg.response_id.clone(),
            stream_id: seg.stream_id.clone(),
            sha256: sha256.into(),
            bytes,
            encoding: "s16le".into(),
            sample_rate: seg.sample_rate,
            channels: 1,
            chunk_first: seg.chunk_first,
            chunk_last: seg.chunk_last,
            sample_start: seg.sample_start,
            sample_end: seg.sample_end,
            first_event: seg.first_event.clone(),
            last_event: seg.last_event.clone(),
            clock: clock.into(),
            t_ns_first: seg.t_ns_first,
            t_ns_last: seg.t_ns_last,
            path: path.into(),
        }
    }
}

/// The writer thread: segments in, results out. `freeze_after_blob` (tests) stops right after
/// a durable blob, before reporting it, as a crash there would.
pub fn spawn_writer(store: Store, freeze_after_blob: bool) -> (mpsc::Sender<Segment>, mpsc::UnboundedReceiver<Stored>) {
    let (tx, mut rx) = mpsc::channel::<Segment>(QUEUE);
    let (done_tx, done_rx) = mpsc::unbounded_channel();
    std::thread::spawn(move || {
        while let Some(seg) = rx.blocking_recv() {
            let result = match store.put(&seg.pcm) {
                Ok(sha) => {
                    if freeze_after_blob {
                        return;
                    }
                    if crash_after_blob() {
                        eprintln!("rth-agentd: RTH_AGENTD_CRASH_AFTER=media_blob_written: exiting after the durable blob");
                        std::process::exit(86);
                    }
                    let bytes = seg.pcm.len() as u64;
                    let path = format!("media/{sha}");
                    Stored::Durable { seg, sha256: sha, bytes, path }
                }
                Err(e) => Stored::Failed { seg_key: seg.key(), chunks: (seg.chunk_first, seg.chunk_last), why: e.to_string() },
            };
            if done_tx.send(result).is_err() {
                return;
            }
        }
    });
    (tx, done_rx)
}

/// Count blobs in the store that no reference in `records` names (tolerated, reported).
#[cfg_attr(not(test), allow(dead_code))]
pub fn orphans(dir: &Path, records: &[Envelope]) -> Vec<String> {
    let named: std::collections::HashSet<&str> = records
        .iter()
        .filter_map(|e| match &e.event {
            Event::MediaStored { sha256, .. } => Some(sha256.as_str()),
            _ => None,
        })
        .collect();
    let Ok(rd) = std::fs::read_dir(dir) else { return vec![] };
    let mut out: Vec<String> = rd
        .filter_map(|e| e.ok())
        .filter_map(|e| e.file_name().into_string().ok())
        .filter(|n| n.len() == 64 && n.bytes().all(|b| b.is_ascii_hexdigit()) && !named.contains(n.as_str()))
        .collect();
    out.sort();
    out
}

#[cfg(test)]
mod tests {
    use super::*;

    fn dir(name: &str) -> PathBuf {
        let d = std::env::temp_dir().join(format!("rth-media-{name}-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&d);
        std::fs::create_dir_all(&d).unwrap();
        d
    }

    #[test]
    fn put_is_content_addressed_idempotent_and_repairs_a_damaged_blob() {
        let d = dir("put");
        let store = Store::open(&d.join("media")).unwrap();
        let sha = store.put(b"abcd").unwrap();
        assert_eq!(sha, hex(&Sha256::digest(b"abcd")));
        assert_eq!(store.put(b"abcd").unwrap(), sha);
        assert_eq!(verify(&store.path_of(&sha), &sha, 4), Resolution::Ok);
        std::fs::write(store.path_of(&sha), b"ab").unwrap();
        assert_eq!(verify(&store.path_of(&sha), &sha, 4), Resolution::WrongLength { got: 2 });
        std::fs::write(store.path_of(&sha), b"abce").unwrap();
        assert!(matches!(verify(&store.path_of(&sha), &sha, 4), Resolution::WrongHash { .. }));
        store.put(b"abcd").unwrap();
        assert_eq!(verify(&store.path_of(&sha), &sha, 4), Resolution::Ok);
        std::fs::remove_file(store.path_of(&sha)).unwrap();
        assert_eq!(verify(&store.path_of(&sha), &sha, 4), Resolution::Missing);
        // No temp files are left behind.
        assert!(std::fs::read_dir(d.join("media")).unwrap().all(|e| !e.unwrap().file_name().to_string_lossy().starts_with(".tmp")));
    }

    #[test]
    fn segments_are_contiguous_and_cut_at_size_and_gaps() {
        let mut s = Segmenter::default();
        let pcm = vec![1u8; 9600];
        let mut cut = Vec::new();
        for c in 0..4u64 {
            cut.extend(s.push(Chunk { media: "agent_audio", stream: "r1", sample_rate: 24_000, chunk: c, sample_offset: c * 4800, event: "e", t_ns: c, pcm: &pcm }));
        }
        assert_eq!(cut.len(), 1, "cut at {SEGMENT_BYTES} bytes");
        assert_eq!((cut[0].chunk_first, cut[0].chunk_last, cut[0].sample_start, cut[0].sample_end), (0, 3, 0, 19_200));
        // A gap (chunk 5 after 4) closes the open segment first.
        assert!(s.push(Chunk { media: "agent_audio", stream: "r1", sample_rate: 24_000, chunk: 4, sample_offset: 19_200, event: "e", t_ns: 4, pcm: &pcm }).is_empty());
        let g = s.push(Chunk { media: "agent_audio", stream: "r1", sample_rate: 24_000, chunk: 6, sample_offset: 28_800, event: "e", t_ns: 6, pcm: &pcm });
        assert_eq!((g[0].chunk_first, g[0].chunk_last), (4, 4));
        let last = s.finish("agent_audio", "r1").unwrap();
        assert_eq!((last.chunk_first, last.sample_start, last.sample_end), (6, 28_800, 33_600));
    }

    fn minimal_png(width: u32, height: u32) -> Vec<u8> {
        let mut out = vec![0x89, b'P', b'N', b'G', 0x0D, 0x0A, 0x1A, 0x0A];
        out.extend_from_slice(&13u32.to_be_bytes());
        out.extend_from_slice(b"IHDR");
        out.extend_from_slice(&width.to_be_bytes());
        out.extend_from_slice(&height.to_be_bytes());
        out.extend_from_slice(&[8, 2, 0, 0, 0]); // bit depth, color type, compression, filter, interlace
        out.extend_from_slice(&0u32.to_be_bytes()); // crc placeholder
        out
    }

    #[test]
    fn put_png_stores_raw_png_content_addressed_and_refuses_webp() {
        let d = dir("png");
        let store = Store::open(&d.join("media")).unwrap();
        let raw = minimal_png(1280, 720);
        let stored = store.put_png(&raw).unwrap();
        assert_eq!((stored.width, stored.height), (1280, 720));
        assert_eq!(stored.bytes, raw.len() as u64);
        assert_eq!(stored.path.as_deref(), Some(format!("media/{}.png", stored.sha256).as_str()));
        assert!(stored.to_data_url().starts_with("data:image/png;base64,"));
        assert_eq!(verify(&store.png_path_of(&stored.sha256), &stored.sha256, stored.bytes), Resolution::Ok);

        // WebP must be explicitly refused (zero WebP transcoding invariant).
        let webp = b"RIFF\x24\x00\x00\x00WEBPVP8 \x18\x00\x00\x00\x00\x00\x00\x00";
        let err = store.put_png(webp).unwrap_err();
        assert!(err.to_string().contains("WebP"), "{err}");
    }
}
