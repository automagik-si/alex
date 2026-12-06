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

    let out_w = (crop_w * scale).min(MAX_ZOOM_DIM_PX).max(1);
    let out_h = (crop_h * scale).min(MAX_ZOOM_DIM_PX).max(1);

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

    let mut png_bytes = Vec::new();
    {
        let mut encoder = png::Encoder::new(&mut png_bytes, out_w, out_h);
        encoder.set_color(png::ColorType::Rgba);
        encoder.set_depth(png::BitDepth::Eight);
        let mut writer = encoder.write_header().context("encoding zoomed PNG header")?;
        writer.write_image_data(&out_rgba).context("encoding zoomed PNG pixels")?;
    }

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
            for chunk in bytes[..pixels * 3].chunks_exact(3) {
                out.extend_from_slice(&[chunk[0], chunk[1], chunk[2], 255]);
            }
            Ok(out)
        }
        png::ColorType::GrayscaleAlpha => {
            if bytes.len() < pixels * 2 {
                bail!("truncated GrayscaleAlpha PNG buffer");
            }
            let mut out = Vec::with_capacity(pixels * 4);
            for chunk in bytes[..pixels * 2].chunks_exact(2) {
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
}
