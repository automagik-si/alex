//! Omnipresent native multimodal media ingestion, classification, and wire translation.
//!
//! Shared across EVERY Alex transport so images, audio, video, and files flow losslessly
//! through:
//! - Codex `app-server` JSON-RPC 2.0 (`UserInput`: `text`, `image`, `localImage`, `audio`, `localAudio`, `mention`, `skill`)
//! - OpenAI `/v1/chat/completions` (`text`, `image_url`, `input_audio`, `file`, `video_url`)
//! - OpenAI `/v1/responses` (`input_text`, `input_image`, `input_audio`, `input_file`)
//! - Workspace tools (`view_image`, `view_media`, `read`) and headless `alex run`.

use std::path::{Path, PathBuf};

use alex_agentd::alex_llm::ContentPart;
use anyhow::{Context, Result, bail};
use base64::Engine;
use base64::engine::general_purpose::STANDARD as B64;
use serde_json::Value;
use sha2::{Digest, Sha256};

/// Maximum single local media file size read inline (20 MiB).
pub const MAX_INLINE_MEDIA_BYTES: usize = 20 * 1024 * 1024;

/// Classified media kind for local files & attachments.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum MediaKind {
    Image { mime: &'static str, is_png: bool },
    Audio { mime: &'static str, format: &'static str },
    Video { mime: &'static str },
    Document { mime: &'static str },
}

/// Detect canonical MIME type & modality from file extension (and magic header fallback for PNG/JPEG).
pub fn classify_media_path(path: &Path, magic: &[u8]) -> Option<MediaKind> {
    if magic.starts_with(b"\x89PNG\r\n\x1a\n") {
        return Some(MediaKind::Image { mime: "image/png", is_png: true });
    }
    if magic.starts_with(b"\xFF\xD8\xFF") {
        return Some(MediaKind::Image { mime: "image/jpeg", is_png: false });
    }
    let ext = path
        .extension()
        .and_then(|e| e.to_str())
        .map(|s| s.to_ascii_lowercase())
        .unwrap_or_default();
    match ext.as_str() {
        "png" => Some(MediaKind::Image { mime: "image/png", is_png: true }),
        "jpg" | "jpeg" => Some(MediaKind::Image { mime: "image/jpeg", is_png: false }),
        "webp" => Some(MediaKind::Image { mime: "image/webp", is_png: false }),
        "gif" => Some(MediaKind::Image { mime: "image/gif", is_png: false }),
        "bmp" => Some(MediaKind::Image { mime: "image/bmp", is_png: false }),
        "wav" => Some(MediaKind::Audio { mime: "audio/wav", format: "wav" }),
        "mp3" => Some(MediaKind::Audio { mime: "audio/mpeg", format: "mp3" }),
        "ogg" | "opus" => Some(MediaKind::Audio { mime: "audio/ogg", format: "ogg" }),
        "flac" => Some(MediaKind::Audio { mime: "audio/flac", format: "flac" }),
        "m4a" | "aac" => Some(MediaKind::Audio { mime: "audio/mp4", format: "m4a" }),
        "webm" => Some(MediaKind::Audio { mime: "audio/webm", format: "webm" }),
        "mp4" | "m4v" => Some(MediaKind::Video { mime: "video/mp4" }),
        "mov" => Some(MediaKind::Video { mime: "video/quicktime" }),
        "mkv" => Some(MediaKind::Video { mime: "video/x-matroska" }),
        "pdf" => Some(MediaKind::Document { mime: "application/pdf" }),
        _ => None,
    }
}

/// Read PNG dimensions from an IHDR header without decompressing pixels.
fn png_dimensions(bytes: &[u8]) -> Option<(u32, u32)> {
    if bytes.len() < 24 || !bytes.starts_with(b"\x89PNG\r\n\x1a\n") {
        return None;
    }
    let w = u32::from_be_bytes([bytes[16], bytes[17], bytes[18], bytes[19]]);
    let h = u32::from_be_bytes([bytes[20], bytes[21], bytes[22], bytes[23]]);
    Some((w, h))
}

/// Load a local image, audio, video, or PDF file into a native `ContentPart`
/// (preserving lossless PNGs verbatim with exact width/height/SHA-256).
pub fn load_local_media_part(path: &Path, detail: Option<String>) -> Result<ContentPart> {
    let meta = std::fs::metadata(path)
        .with_context(|| format!("inspecting media file {}", path.display()))?;
    if !meta.is_file() {
        bail!("media path is not a regular file: {}", path.display());
    }
    if meta.len() as usize > MAX_INLINE_MEDIA_BYTES {
        bail!(
            "media file {} exceeds {} MiB inline limit ({} bytes)",
            path.display(),
            MAX_INLINE_MEDIA_BYTES / (1024 * 1024),
            meta.len()
        );
    }
    let bytes = std::fs::read(path)
        .with_context(|| format!("reading media file {}", path.display()))?;
    let kind = classify_media_path(path, &bytes).ok_or_else(|| {
        anyhow::anyhow!("unsupported media format for {}", path.display())
    })?;
    let filename = path.file_name().and_then(|n| n.to_str()).map(str::to_string);

    match kind {
        MediaKind::Image { is_png: true, .. } => {
            let bytes = crate::image_ops::normalize_png_to_rgb8(&bytes).unwrap_or(bytes);
            let (width, height) = png_dimensions(&bytes).unwrap_or((1024, 1024));
            let sha256 = format!("{:x}", Sha256::digest(&bytes));
            let data_url = format!("data:image/png;base64,{}", B64.encode(&bytes));
            Ok(ContentPart::ImagePng { data_url, sha256, width, height })
        }
        MediaKind::Image { mime, is_png: false } => {
            // Normalize 1-channel grayscale or 4-channel CMYK JPEGs to lossless 3-channel RGB8 PNG
            // so vision preprocessors expecting [1, 3, H, W] never crash with HTTP 500 broadcast errors.
            if mime == "image/jpeg"
                && let Some(rgb_png) = crate::image_ops::normalize_jpeg_to_rgb8_png_if_non_rgb(&bytes)
            {
                let data_url = format!("data:image/png;base64,{}", B64.encode(&rgb_png));
                if detail.is_some() {
                    return Ok(ContentPart::ImageUrl { url: data_url, detail });
                }
                let (width, height) = png_dimensions(&rgb_png).unwrap_or((1024, 1024));
                let sha256 = format!("{:x}", Sha256::digest(&rgb_png));
                return Ok(ContentPart::ImagePng { data_url, sha256, width, height });
            }
            let url = format!("data:{mime};base64,{}", B64.encode(&bytes));
            Ok(ContentPart::ImageUrl { url, detail })
        }
        MediaKind::Audio { format, .. } => Ok(ContentPart::InputAudio {
            data_base64: B64.encode(&bytes),
            format: format.to_string(),
        }),
        MediaKind::Video { mime } | MediaKind::Document { mime } => Ok(ContentPart::MediaFile {
            mime_type: mime.to_string(),
            filename,
            url_or_data: format!("data:{mime};base64,{}", B64.encode(&bytes)),
        }),
    }
}

/// Parse OpenAI Chat Completions OR Responses API message content into native `ContentPart`s.
pub fn parse_openai_content_parts(val: &Value) -> Vec<ContentPart> {
    if let Some(s) = val.as_str() {
        return if s.is_empty() { vec![] } else { vec![ContentPart::Text(s.to_string())] };
    }
    let Some(arr) = val.as_array() else {
        return Vec::new();
    };
    let mut parts = Vec::with_capacity(arr.len());
    for item in arr {
        let ty = item.get("type").and_then(Value::as_str).unwrap_or("text");
        match ty {
            "text" | "input_text" | "output_text" => {
                if let Some(t) = item.get("text").and_then(Value::as_str)
                    && !t.is_empty()
                {
                    parts.push(ContentPart::Text(t.to_string()));
                }
            }
            "image_url" => {
                let img = item.get("image_url");
                let url = img
                    .and_then(|v| v.as_str().or_else(|| v.get("url").and_then(Value::as_str)))
                    .map(str::to_string);
                let detail = img
                    .and_then(|v| v.get("detail").and_then(Value::as_str))
                    .map(str::to_string);
                if let Some(url) = url {
                    parts.push(ContentPart::ImageUrl { url, detail });
                }
            }
            "input_image" => {
                let url = item
                    .get("image_url")
                    .or_else(|| item.get("url"))
                    .and_then(Value::as_str)
                    .map(str::to_string);
                let detail = item.get("detail").and_then(Value::as_str).map(str::to_string);
                if let Some(url) = url {
                    parts.push(ContentPart::ImageUrl { url, detail });
                }
            }
            "input_audio" => {
                let audio = item.get("input_audio").unwrap_or(item);
                if let Some(data) = audio.get("data").and_then(Value::as_str) {
                    let format = audio
                        .get("format")
                        .and_then(Value::as_str)
                        .unwrap_or("wav")
                        .to_string();
                    parts.push(ContentPart::InputAudio {
                        data_base64: data.to_string(),
                        format,
                    });
                }
            }
            "video_url" | "input_video" => {
                let url = item
                    .get("video_url")
                    .and_then(|v| v.as_str().or_else(|| v.get("url").and_then(Value::as_str)))
                    .or_else(|| item.get("url").and_then(Value::as_str))
                    .map(str::to_string);
                if let Some(url) = url {
                    parts.push(ContentPart::MediaFile {
                        mime_type: "video/mp4".into(),
                        filename: None,
                        url_or_data: url,
                    });
                }
            }
            "file" | "input_file" => {
                let f = item.get("file").unwrap_or(item);
                let data = f
                    .get("file_data")
                    .or_else(|| f.get("url"))
                    .and_then(Value::as_str)
                    .map(str::to_string);
                let filename = f.get("filename").and_then(Value::as_str).map(str::to_string);
                if let Some(url_or_data) = data {
                    let mime_type = f
                        .get("mime_type")
                        .and_then(Value::as_str)
                        .unwrap_or("application/octet-stream")
                        .to_string();
                    parts.push(ContentPart::MediaFile { mime_type, filename, url_or_data });
                }
            }
            _ => {
                if let Some(t) = item.get("text").and_then(Value::as_str)
                    && !t.is_empty()
                {
                    parts.push(ContentPart::Text(t.to_string()));
                }
            }
        }
    }
    parts
}

/// Parse Codex `app-server` `turn/start` `input: Vec<UserInput>` into `(preview_text, ContentParts)`.
/// Supports `text`, `image`, `localImage`, `audio`, `localAudio`, `mention`, and `skill`.
pub fn parse_codex_user_inputs(inputs: &[Value], cwd: &Path) -> (String, Vec<ContentPart>) {
    let mut preview_chunks: Vec<String> = Vec::new();
    let mut parts: Vec<ContentPart> = Vec::new();

    for item in inputs {
        let ty = item.get("type").and_then(Value::as_str).unwrap_or("text");
        match ty {
            "text" => {
                if let Some(text) = item.get("text").and_then(Value::as_str)
                    && !text.is_empty()
                {
                    preview_chunks.push(text.to_string());
                    parts.push(ContentPart::Text(text.to_string()));
                }
            }
            "image" => {
                let detail = item.get("detail").and_then(Value::as_str).map(str::to_string);
                if let Some(url) = item.get("url").and_then(Value::as_str) {
                    preview_chunks.push("[image]".into());
                    parts.push(ContentPart::ImageUrl { url: url.to_string(), detail });
                } else if let Some(fid) = item.get("fileId").and_then(Value::as_str) {
                    preview_chunks.push(format!("[image:{fid}]"));
                    parts.push(ContentPart::Text(format!("[attached image fileId={fid}]")));
                }
            }
            "localImage" => {
                let detail = item.get("detail").and_then(Value::as_str).map(str::to_string);
                if let Some(raw_path) = item.get("path").and_then(Value::as_str) {
                    let resolved = resolve_path(cwd, raw_path);
                    match load_local_media_part(&resolved, detail) {
                        Ok(part) => {
                            preview_chunks.push(format!("[image:{}]", resolved.display()));
                            parts.push(ContentPart::Text(format!(
                                "Attached local image: `{}`",
                                resolved.display()
                            )));
                            parts.push(part);
                        }
                        Err(err) => {
                            parts.push(ContentPart::Text(format!(
                                "[failed to load local image {}: {err}]",
                                resolved.display()
                            )));
                        }
                    }
                }
            }
            "audio" => {
                if let Some(data) = item.get("data").and_then(Value::as_str) {
                    let format = item
                        .get("format")
                        .and_then(Value::as_str)
                        .unwrap_or("wav")
                        .to_string();
                    preview_chunks.push(format!("[audio:{format}]"));
                    parts.push(ContentPart::InputAudio {
                        data_base64: data.to_string(),
                        format,
                    });
                } else if let Some(url) = item.get("url").and_then(Value::as_str) {
                    preview_chunks.push("[audio]".into());
                    parts.push(ContentPart::MediaFile {
                        mime_type: "audio/wav".into(),
                        filename: None,
                        url_or_data: url.to_string(),
                    });
                }
            }
            "localAudio" => {
                if let Some(raw_path) = item.get("path").and_then(Value::as_str) {
                    let resolved = resolve_path(cwd, raw_path);
                    match load_local_media_part(&resolved, None) {
                        Ok(part) => {
                            preview_chunks.push(format!("[audio:{}]", resolved.display()));
                            parts.push(ContentPart::Text(format!(
                                "Attached local audio: `{}`",
                                resolved.display()
                            )));
                            parts.push(part);
                        }
                        Err(err) => {
                            parts.push(ContentPart::Text(format!(
                                "[failed to load local audio {}: {err}]",
                                resolved.display()
                            )));
                        }
                    }
                }
            }
            "mention" | "skill" => {
                let name = item.get("name").and_then(Value::as_str).unwrap_or("");
                if let Some(raw_path) = item.get("path").and_then(Value::as_str) {
                    let resolved = resolve_path(cwd, raw_path);
                    if let Ok(part) = load_local_media_part(&resolved, None) {
                        parts.push(ContentPart::Text(format!("Attached media `{name}` ({}):", resolved.display())));
                        parts.push(part);
                    } else if let Ok(text) = std::fs::read_to_string(&resolved) {
                        let clipped: String = text.chars().take(32_000).collect();
                        parts.push(ContentPart::Text(format!(
                            "Referenced {ty} `{name}` (`{}`):\n```\n{clipped}\n```",
                            resolved.display()
                        )));
                    }
                }
            }
            _ => {}
        }
    }

    let preview = preview_chunks.join(" ").trim().to_string();
    (preview, parts)
}

fn resolve_path(cwd: &Path, raw: &str) -> PathBuf {
    let p = PathBuf::from(raw);
    if p.is_absolute() { p } else { cwd.join(p) }
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;

    #[test]
    fn parses_openai_chat_and_responses_multimodal_parts() {
        let content = json!([
            { "type": "input_text", "text": "Inspect this screenshot and clip" },
            { "type": "image_url", "image_url": { "url": "data:image/png;base64,AAAA", "detail": "high" } },
            { "type": "input_audio", "input_audio": { "data": "UklGRg==", "format": "wav" } },
            { "type": "video_url", "video_url": { "url": "https://example.com/clip.mp4" } }
        ]);
        let parts = parse_openai_content_parts(&content);
        assert_eq!(parts.len(), 4);
        assert!(matches!(&parts[0], ContentPart::Text(t) if t.contains("Inspect")));
        assert!(matches!(&parts[1], ContentPart::ImageUrl { detail: Some(d), .. } if d == "high"));
        assert!(matches!(&parts[2], ContentPart::InputAudio { format, .. } if format == "wav"));
        assert!(matches!(&parts[3], ContentPart::MediaFile { mime_type, .. } if mime_type == "video/mp4"));
    }

    #[test]
    fn loads_local_png_and_wav_from_codex_user_inputs() {
        let dir = std::env::temp_dir().join(format!("alex-mm-test-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).unwrap();
        // Minimal valid 1x1 PNG header + IHDR bytes
        let mut png_bytes = vec![0x89, b'P', b'N', b'G', 0x0d, 0x0a, 0x1a, 0x0a];
        png_bytes.extend_from_slice(&[0, 0, 0, 13, b'I', b'H', b'D', b'R']);
        png_bytes.extend_from_slice(&16u32.to_be_bytes());
        png_bytes.extend_from_slice(&9u32.to_be_bytes());
        std::fs::write(dir.join("shot.png"), &png_bytes).unwrap();
        std::fs::write(dir.join("clip.wav"), b"RIFF\x00\x00\x00\x00WAVE").unwrap();

        let inputs = vec![
            json!({ "type": "text", "text": "Analyze both" }),
            json!({ "type": "localImage", "path": "shot.png" }),
            json!({ "type": "localAudio", "path": "clip.wav" }),
        ];
        let (preview, parts) = parse_codex_user_inputs(&inputs, &dir);
        assert!(preview.contains("Analyze both"));
        assert!(parts.iter().any(|p| matches!(p, ContentPart::ImagePng { width: 16, height: 9, .. })));
        assert!(parts.iter().any(|p| matches!(p, ContentPart::InputAudio { format, .. } if format == "wav")));
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn normalized_grayscale_jpeg_preserves_explicit_detail_setting() {
        let dir = std::env::temp_dir().join(format!("alex-mm-gray-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).unwrap();
        let hex = "ffd8ffe000104a46494600010100000100010000ffdb0043000201010101010201010102020202020403020202020504040304060506060605060606070908060709070606080b08090a0a0a0a0a06080b0c0b0a0c090a0a0affc0000b080008000801011100ffc4001f0000010501010101010100000000000000000102030405060708090a0bffc400b5100002010303020403050504040000017d01020300041105122131410613516107227114328191a1082342b1c11552d1f02433627282090a161718191a25262728292a3435363738393a434445464748494a535455565758595a636465666768696a737475767778797a838485868788898a92939495969798999aa2a3a4a5a6a7a8a9aab2b3b4b5b6b7b8b9bac2c3c4c5c6c7c8c9cad2d3d4d5d6d7d8d9dae1e2e3e4e5e6e7e8e9eaf1f2f3f4f5f6f7f8f9faffda0008010100003f002bffd9";
        let bytes: Vec<u8> = (0..hex.len())
            .step_by(2)
            .map(|i| u8::from_str_radix(&hex[i..i + 2], 16).unwrap())
            .collect();
        let jpg_path = dir.join("gray.jpg");
        std::fs::write(&jpg_path, &bytes).unwrap();

        let with_detail = load_local_media_part(&jpg_path, Some("low".into())).unwrap();
        assert!(matches!(
            with_detail,
            ContentPart::ImageUrl { ref url, detail: Some(ref d) }
                if url.starts_with("data:image/png;base64,") && d == "low"
        ));

        let no_detail = load_local_media_part(&jpg_path, None).unwrap();
        assert!(matches!(
            no_detail,
            ContentPart::ImagePng { ref data_url, width: 8, height: 8, .. }
                if data_url.starts_with("data:image/png;base64,")
        ));
        let _ = std::fs::remove_dir_all(&dir);
    }
}
