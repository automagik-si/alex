//! Lossless PNG crop & nearest-neighbor zoom aligned to Qwen4VL's empirical 32×32 px patch stride (H4).
//!
//! Used by the `zoom_image` tool so the model can inspect fine shader details (droplet refraction,
//! specular aliasing, banding, thin wires, reflections) at lossless pixel fidelity without WebP
//! compression or blurry bicubic interpolation.

use std::io::Cursor;

use anyhow::{Context, Result, bail};

/// Empirical Qwen4VLProcessor effective patch stride (`patch_size=16`, `spatial_merge_size=2`).
pub const QWEN4_VL_STRIDE_PX: u32 = 32;
pub const MAX_ZOOM_DIM_PX: u32 = 1_280;

#[derive(Debug, Clone)]
pub struct ZoomResult {
    pub png_bytes: Vec<u8>,
    pub src_width: u32,
    pub src_height: u32,
    pub crop_x: u32,
    pub crop_y: u32,
    pub crop_w: u32,
    pub crop_h: u32,
    pub out_width: u32,
    pub out_height: u32,
    pub scale: u32,
}

/// Crop a normalized `[0..=1000]` bounding box `(x1, y1, x2, y2)` from a raw PNG and nearest-neighbor
/// zoom by `scale` (`1..=4`), aligning output dimensions to Qwen4VL's 32×32 px stride whenever source
/// bounds allow (never introducing synthetic borders when avoidable, never using lossy WebP).
pub fn crop_and_zoom_png(
    raw_png: &[u8],
    x1: u32,
    y1: u32,
    x2: u32,
    y2: u32,
    requested_scale: u32,
) -> Result<ZoomResult> {
    if x1 >= x2 || y1 >= y2 || x2 > 1_000 || y2 > 1_000 {
        bail!(
            "invalid normalized crop box ({x1},{y1})..({x2},{y2}); expected 0 <= x1 < x2 <= 1000 and 0 <= y1 < y2 <= 1000"
        );
    }

    let mut decoder = png::Decoder::new(Cursor::new(raw_png));
    decoder.set_transformations(png::Transformations::EXPAND | png::Transformations::STRIP_16);
    let mut reader = decoder.read_info().context("decoding PNG header")?;
    let mut decoded = vec![0u8; reader.output_buffer_size()];
    let info = reader.next_frame(&mut decoded).context("decoding PNG pixels")?;
    decoded.truncate(info.buffer_size());

    let src_w = info.width;
    let src_h = info.height;
    if src_w == 0 || src_h == 0 {
        bail!("source PNG has zero dimensions ({src_w}x{src_h})");
    }

    let rgba = to_rgba8(&decoded, info.color_type, src_w, src_h)?;

    let px1 = ((x1 as u64 * src_w as u64) / 1_000) as u32;
    let py1 = ((y1 as u64 * src_h as u64) / 1_000) as u32;
    let px2 = ((x2 as u64 * src_w as u64).div_ceil(1_000) as u32).clamp(px1 + 1, src_w);
    let py2 = ((y2 as u64 * src_h as u64).div_ceil(1_000) as u32).clamp(py1 + 1, src_h);

    let req_w = (px2 - px1).max(1);
    let req_h = (py2 - py1).max(1);

    // Clamp scale so zoomed output never exceeds MAX_ZOOM_DIM_PX on either axis.
    let max_scale_x = (MAX_ZOOM_DIM_PX / req_w).max(1);
    let max_scale_y = (MAX_ZOOM_DIM_PX / req_h).max(1);
    let scale = requested_scale.clamp(1, 4).min(max_scale_x).min(max_scale_y).max(1);

    // Align crop dimensions so `crop * scale` lands cleanly on Qwen4VL's 32px stride when possible.
    let stride_in_src = QWEN4_VL_STRIDE_PX.div_ceil(scale).max(1);
    let (crop_x, crop_w) = align_span_to_stride(px1, req_w, src_w, stride_in_src, MAX_ZOOM_DIM_PX / scale);
    let (crop_y, crop_h) = align_span_to_stride(py1, req_h, src_h, stride_in_src, MAX_ZOOM_DIM_PX / scale);

    let out_w = (crop_w * scale).clamp(1, MAX_ZOOM_DIM_PX);
    let out_h = (crop_h * scale).clamp(1, MAX_ZOOM_DIM_PX);

    let mut out_rgba = vec![0u8; (out_w as usize) * (out_h as usize) * 4];
    for oy in 0..out_h {
        let sy = (crop_y + (oy / scale)).min(src_h - 1);
        for ox in 0..out_w {
            let sx = (crop_x + (ox / scale)).min(src_w - 1);
            let src_idx = ((sy as usize) * (src_w as usize) + (sx as usize)) * 4;
            let dst_idx = ((oy as usize) * (out_w as usize) + (ox as usize)) * 4;
            out_rgba[dst_idx..dst_idx + 4].copy_from_slice(&rgba[src_idx..src_idx + 4]);
        }
    }

    let out_rgb = rgba8_to_rgb8_over_white(&out_rgba);
    let png_bytes = encode_rgb8_png(&out_rgb, out_w, out_h).context("encoding zoomed RGB8 PNG")?;

    Ok(ZoomResult {
        png_bytes,
        src_width: src_w,
        src_height: src_h,
        crop_x,
        crop_y,
        crop_w,
        crop_h,
        out_width: out_w,
        out_height: out_h,
        scale,
    })
}

fn align_span_to_stride(start: u32, len: u32, limit: u32, stride: u32, max_len: u32) -> (u32, u32) {
    let cap = limit.min(max_len.max(1));
    let mut aligned = len.div_ceil(stride) * stride;
    if aligned > cap {
        let down = (cap / stride) * stride;
        aligned = if down >= len.min(cap) && down > 0 { down } else { len.min(cap) };
    }
    let aligned = aligned.max(1).min(cap);
    let grow = aligned.saturating_sub(len);
    let mut new_start = start.saturating_sub(grow / 2);
    if new_start + aligned > limit {
        new_start = limit.saturating_sub(aligned);
    }
    (new_start, aligned)
}

fn rgba8_to_rgb8_over_white(rgba: &[u8]) -> Vec<u8> {
    let mut rgb = Vec::with_capacity((rgba.len() / 4) * 3);
    for px in rgba.as_chunks::<4>().0 {
        let a = px[3] as u32;
        if a == 255 {
            rgb.extend_from_slice(&[px[0], px[1], px[2]]);
        } else if a == 0 {
            rgb.extend_from_slice(&[255, 255, 255]);
        } else {
            let inv = 255 - a;
            let r = ((px[0] as u32 * a) + (255 * inv) + 127) / 255;
            let g = ((px[1] as u32 * a) + (255 * inv) + 127) / 255;
            let b = ((px[2] as u32 * a) + (255 * inv) + 127) / 255;
            rgb.extend_from_slice(&[r as u8, g as u8, b as u8]);
        }
    }
    rgb
}

fn encode_rgb8_png(rgb: &[u8], width: u32, height: u32) -> Result<Vec<u8>> {
    let mut png_bytes = Vec::new();
    let mut encoder = png::Encoder::new(&mut png_bytes, width, height);
    encoder.set_color(png::ColorType::Rgb);
    encoder.set_depth(png::BitDepth::Eight);
    let mut writer = encoder.write_header().context("encoding RGB8 PNG header")?;
    writer.write_image_data(rgb).context("encoding RGB8 PNG pixels")?;
    drop(writer);
    Ok(png_bytes)
}

/// Normalize non-RGB8 PNGs (1-channel Grayscale, Grayscale+Alpha, Indexed, RGBA, or 16-bit)
/// into lossless 8-bit 3-channel RGB PNGs (`[1, 3, H, W]`), preventing vision preprocessor
/// channel-broadcast crashes on SGLang/vLLM while keeping already-RGB8 PNGs zero-copy (`None`).
pub fn normalize_png_to_rgb8(raw_png: &[u8]) -> Option<Vec<u8>> {
    if raw_png.len() < 26
        || !raw_png.starts_with(b"\x89PNG\r\n\x1a\n")
        || &raw_png[12..16] != b"IHDR"
    {
        return None;
    }
    let bit_depth = raw_png[24];
    let color_type = raw_png[25];
    // Fast-path: already 8-bit 3-channel RGB PNG -> keep original bytes verbatim (zero overhead).
    if bit_depth == 8 && color_type == 2 {
        return None;
    }

    let mut decoder = png::Decoder::new(Cursor::new(raw_png));
    decoder.set_transformations(png::Transformations::EXPAND | png::Transformations::STRIP_16);
    let mut reader = decoder.read_info().ok()?;
    let mut decoded = vec![0u8; reader.output_buffer_size()];
    let info = reader.next_frame(&mut decoded).ok()?;
    decoded.truncate(info.buffer_size());
    if info.width == 0 || info.height == 0 {
        return None;
    }
    let rgba = to_rgba8(&decoded, info.color_type, info.width, info.height).ok()?;
    let rgb = rgba8_to_rgb8_over_white(&rgba);
    encode_rgb8_png(&rgb, info.width, info.height).ok()
}

/// Inspect a JPEG byte stream's Start-Of-Frame (`SOF0..SOF15`) marker and return its component
/// count (`1` = grayscale, `3` = YCbCr/RGB, `4` = CMYK/YCCK) without decoding pixels.
pub fn jpeg_num_components(raw_jpeg: &[u8]) -> Option<u8> {
    if raw_jpeg.len() < 4 || raw_jpeg[0] != 0xFF || raw_jpeg[1] != 0xD8 {
        return None;
    }
    let mut pos = 2usize;
    while pos + 1 < raw_jpeg.len() {
        while pos < raw_jpeg.len() && raw_jpeg[pos] != 0xFF {
            pos += 1;
        }
        while pos < raw_jpeg.len() && raw_jpeg[pos] == 0xFF {
            pos += 1;
        }
        if pos >= raw_jpeg.len() {
            break;
        }
        let marker = raw_jpeg[pos];
        pos += 1;
        // Standalone markers with no length field (RST0..RST7, TEM, SOI, EOI).
        if marker == 0x00 || marker == 0x01 || (0xD0..=0xD8).contains(&marker) {
            continue;
        }
        // EOI or SOS (frame header always precedes Start Of Scan).
        if marker == 0xD9 || marker == 0xDA {
            break;
        }
        if pos + 2 > raw_jpeg.len() {
            break;
        }
        let seg_len = u16::from_be_bytes([raw_jpeg[pos], raw_jpeg[pos + 1]]) as usize;
        if seg_len < 2 || pos + seg_len > raw_jpeg.len() {
            break;
        }
        // SOF0..SOF3, SOF5..SOF7, SOF9..SOF11, SOF13..SOF15 (skip DHT=C4, JPG=C8, DAC=CC).
        let is_sof = matches!(
            marker,
            0xC0..=0xC3 | 0xC5..=0xC7 | 0xC9..=0xCB | 0xCD..=0xCF
        );
        if is_sof && seg_len >= 8 {
            return Some(raw_jpeg[pos + 7]);
        }
        pos += seg_len;
    }
    None
}

/// If `raw_jpeg` is NOT 3-channel RGB/YCbCr (e.g. a 1-channel grayscale JPEG that crashes
/// SGLang's Qwen4-VL preprocessor with `[1, 1, H, W] != [1, 3, H, W]`, or 4-channel CMYK),
/// decode it and return a lossless 8-bit 3-channel RGB PNG. Standard 3-channel JPEGs return
/// `None` so they pass through at zero cost.
pub fn normalize_jpeg_to_rgb8_png_if_non_rgb(raw_jpeg: &[u8]) -> Option<Vec<u8>> {
    let comps = jpeg_num_components(raw_jpeg)?;
    if comps == 3 {
        return None;
    }
    use zune_jpeg::JpegDecoder;
    use zune_jpeg::zune_core::colorspace::ColorSpace;
    use zune_jpeg::zune_core::options::DecoderOptions;

    let opts = DecoderOptions::default().jpeg_set_out_colorspace(ColorSpace::RGB);
    let mut decoder = JpegDecoder::new_with_options(Cursor::new(raw_jpeg), opts);
    let pixels = decoder.decode().ok()?;
    let (w, h) = decoder.dimensions()?;
    if w == 0 || h == 0 {
        return None;
    }
    let expected_rgb = w.checked_mul(h)?.checked_mul(3)?;
    let rgb = if pixels.len() == expected_rgb {
        pixels
    } else if pixels.len() == w * h {
        let mut expanded = Vec::with_capacity(expected_rgb);
        for &g in &pixels {
            expanded.extend_from_slice(&[g, g, g]);
        }
        expanded
    } else {
        return None;
    };
    encode_rgb8_png(&rgb, w as u32, h as u32).ok()
}

fn to_rgba8(bytes: &[u8], color_type: png::ColorType, w: u32, h: u32) -> Result<Vec<u8>> {
    let pixels = (w as usize) * (h as usize);
    match color_type {
        png::ColorType::Rgba => {
            if bytes.len() < pixels * 4 {
                bail!("truncated RGBA PNG buffer");
            }
            Ok(bytes[..pixels * 4].to_vec())
        }
        png::ColorType::Rgb => {
            if bytes.len() < pixels * 3 {
                bail!("truncated RGB PNG buffer");
            }
            let mut out = Vec::with_capacity(pixels * 4);
            for chunk in bytes[..pixels * 3].as_chunks::<3>().0 {
                out.extend_from_slice(&[chunk[0], chunk[1], chunk[2], 255]);
            }
            Ok(out)
        }
        png::ColorType::GrayscaleAlpha => {
            if bytes.len() < pixels * 2 {
                bail!("truncated GrayscaleAlpha PNG buffer");
            }
            let mut out = Vec::with_capacity(pixels * 4);
            for chunk in bytes[..pixels * 2].as_chunks::<2>().0 {
                out.extend_from_slice(&[chunk[0], chunk[0], chunk[0], chunk[1]]);
            }
            Ok(out)
        }
        png::ColorType::Grayscale => {
            if bytes.len() < pixels {
                bail!("truncated Grayscale PNG buffer");
            }
            let mut out = Vec::with_capacity(pixels * 4);
            for &g in &bytes[..pixels] {
                out.extend_from_slice(&[g, g, g, 255]);
            }
            Ok(out)
        }
        other => bail!("unsupported PNG color type after expansion: {other:?}"),
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use alex_agentd::media::StoredPng;

    fn encode_test_png(w: u32, h: u32) -> Vec<u8> {
        let mut rgba = vec![0u8; (w as usize) * (h as usize) * 4];
        for y in 0..h {
            for x in 0..w {
                let i = ((y as usize) * (w as usize) + (x as usize)) * 4;
                rgba[i] = (x % 256) as u8;
                rgba[i + 1] = (y % 256) as u8;
                rgba[i + 2] = 180;
                rgba[i + 3] = 255;
            }
        }
        let mut out = Vec::new();
        let mut enc = png::Encoder::new(&mut out, w, h);
        enc.set_color(png::ColorType::Rgba);
        enc.set_depth(png::BitDepth::Eight);
        enc.write_header().unwrap().write_image_data(&rgba).unwrap();
        out
    }

    #[test]
    fn zoom_image_crops_aligns_to_32px_qwen4_stride_and_produces_valid_lossless_png() {
        let raw = encode_test_png(1280, 720);
        let z = crop_and_zoom_png(&raw, 250, 250, 500, 500, 2).expect("zoom");
        assert_eq!((z.src_width, z.src_height), (1280, 720));
        assert_eq!(z.out_width % QWEN4_VL_STRIDE_PX, 0, "out_width={} not 32px-aligned", z.out_width);
        assert_eq!(z.out_height % QWEN4_VL_STRIDE_PX, 0, "out_height={} not 32px-aligned", z.out_height);
        assert!(z.out_width <= MAX_ZOOM_DIM_PX && z.out_height <= MAX_ZOOM_DIM_PX);

        let stored = StoredPng::from_bytes(z.png_bytes).expect("valid PNG");
        assert_eq!((stored.width, stored.height), (z.out_width, z.out_height));
        assert!(stored.to_data_url().starts_with("data:image/png;base64,"));
    }

    #[test]
    fn zoom_image_rejects_inverted_or_out_of_range_boxes() {
        let raw = encode_test_png(128, 128);
        assert!(crop_and_zoom_png(&raw, 500, 100, 400, 200, 2).is_err());
        assert!(crop_and_zoom_png(&raw, 0, 0, 1001, 500, 2).is_err());
    }

    fn decode_hex(hex: &str) -> Vec<u8> {
        (0..hex.len())
            .step_by(2)
            .map(|i| u8::from_str_radix(&hex[i..i + 2], 16).unwrap())
            .collect()
    }

    #[test]
    fn normalize_png_to_rgb8_converts_grayscale_and_rgba_and_skips_rgb8() {
        // 1-channel Grayscale PNG -> normalized to 3-channel RGB8 PNG (color_type=2).
        let mut gray_png = Vec::new();
        {
            let mut enc = png::Encoder::new(&mut gray_png, 4, 4);
            enc.set_color(png::ColorType::Grayscale);
            enc.set_depth(png::BitDepth::Eight);
            enc.write_header().unwrap().write_image_data(&[128u8; 16]).unwrap();
        }
        assert_eq!(gray_png[25], 0);
        let norm = normalize_png_to_rgb8(&gray_png).expect("grayscale PNG must normalize to RGB8");
        assert_eq!(norm[24], 8);
        assert_eq!(norm[25], 2, "expected 3-channel RGB PNG (color_type=2)");

        // Already-RGB8 PNG -> fast-path zero-copy None!
        assert!(normalize_png_to_rgb8(&norm).is_none());

        // Transparent RGBA PNG -> normalized to 3-channel RGB8 composited over white.
        let mut rgba_png = Vec::new();
        {
            let mut enc = png::Encoder::new(&mut rgba_png, 2, 1);
            enc.set_color(png::ColorType::Rgba);
            enc.set_depth(png::BitDepth::Eight);
            // Pixel 0: opaque red; Pixel 1: fully transparent black -> white over white!
            enc.write_header()
                .unwrap()
                .write_image_data(&[200, 10, 20, 255, 0, 0, 0, 0])
                .unwrap();
        }
        let norm_rgba = normalize_png_to_rgb8(&rgba_png).expect("RGBA PNG must normalize to RGB8");
        assert_eq!(norm_rgba[25], 2);
        let dec = png::Decoder::new(Cursor::new(&norm_rgba));
        let mut r = dec.read_info().unwrap();
        let mut buf = vec![0u8; r.output_buffer_size()];
        let info = r.next_frame(&mut buf).unwrap();
        assert_eq!(&buf[..info.buffer_size()], &[200, 10, 20, 255, 255, 255]);
    }

    #[test]
    fn normalize_jpeg_converts_1ch_grayscale_to_rgb8_png_and_skips_3ch_rgb() {
        // Real 8x8 1-channel grayscale JPEG (same failure class as TB4 fin-saccr-rwa Article_278_01.jpg).
        let gray_jpg = decode_hex(
            "ffd8ffe000104a46494600010100000100010000ffdb0043000201010101010201010102020202020403020202020504040304060506060605060606070908060709070606080b08090a0a0a0a0a06080b0c0b0a0c090a0a0affc0000b080008000801011100ffc4001f0000010501010101010100000000000000000102030405060708090a0bffc400b5100002010303020403050504040000017d01020300041105122131410613516107227114328191a1082342b1c11552d1f02433627282090a161718191a25262728292a3435363738393a434445464748494a535455565758595a636465666768696a737475767778797a838485868788898a92939495969798999aa2a3a4a5a6a7a8a9aab2b3b4b5b6b7b8b9bac2c3c4c5c6c7c8c9cad2d3d4d5d6d7d8d9dae1e2e3e4e5e6e7e8e9eaf1f2f3f4f5f6f7f8f9faffda0008010100003f002bffd9",
        );
        assert_eq!(jpeg_num_components(&gray_jpg), Some(1));
        let rgb_png = normalize_jpeg_to_rgb8_png_if_non_rgb(&gray_jpg)
            .expect("1-channel grayscale JPEG must normalize to 3-channel RGB8 PNG");
        let stored = StoredPng::from_bytes(rgb_png.clone()).expect("valid PNG");
        assert_eq!((stored.width, stored.height), (8, 8));
        assert_eq!(rgb_png[24], 8);
        assert_eq!(rgb_png[25], 2, "must emit 3-channel RGB PNG");

        // Real 8x8 3-channel RGB JPEG -> zero-copy fast path None!
        let rgb_jpg = decode_hex(
            "ffd8ffe000104a46494600010100000100010000ffdb0043000201010101010201010102020202020403020202020504040304060506060605060606070908060709070606080b08090a0a0a0a0a06080b0c0b0a0c090a0a0affdb004301020202020202050303050a0706070a0a0a0a0a0a0a0a0a0a0a0a0a0a0a0a0a0a0a0a0a0a0a0a0a0a0a0a0a0a0a0a0a0a0a0a0a0a0a0a0a0a0a0a0a0a0a0a0a0affc00011080008000803012200021101031101ffc4001f0000010501010101010100000000000000000102030405060708090a0bffc400b5100002010303020403050504040000017d01020300041105122131410613516107227114328191a1082342b1c11552d1f02433627282090a161718191a25262728292a3435363738393a434445464748494a535455565758595a636465666768696a737475767778797a838485868788898a92939495969798999aa2a3a4a5a6a7a8a9aab2b3b4b5b6b7b8b9bac2c3c4c5c6c7c8c9cad2d3d4d5d6d7d8d9dae1e2e3e4e5e6e7e8e9eaf1f2f3f4f5f6f7f8f9faffc4001f0100030101010101010101010000000000000102030405060708090a0bffc400b51100020102040403040705040400010277000102031104052131061241510761711322328108144291a1b1c109233352f0156272d10a162434e125f11718191a262728292a35363738393a434445464748494a535455565758595a636465666768696a737475767778797a82838485868788898a92939495969798999aa2a3a4a5a6a7a8a9aab2b3b4b5b6b7b8b9bac2c3c4c5c6c7c8c9cad2d3d4d5d6d7d8d9dae2e3e4e5e6e7e8e9eaf2f3f4f5f6f7f8f9faffda000c03010002110311003f00cfa28a2bf95cfed83fffd9",
        );
        assert_eq!(jpeg_num_components(&rgb_jpg), Some(3));
        assert!(normalize_jpeg_to_rgb8_png_if_non_rgb(&rgb_jpg).is_none());
    }
}
