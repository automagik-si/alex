//! Perceptual color blending and luminance helpers adapted from
//! `openai/codex` (`codex-rs/tui/src/color.rs` @ `57a86aa4a619b4df16421777106c529f88d16776`, Apache-2.0).

use ratatui::style::Color;

/// Returns `true` when the given RGB background is perceptually light.
pub fn is_light(bg: (u8, u8, u8)) -> bool {
    let (r, g, b) = bg;
    let y = 0.299 * r as f32 + 0.587 * g as f32 + 0.114 * b as f32;
    y > 128.0
}

/// Linear RGB blend between `fg` (at `alpha`) and `bg` (at `1 - alpha`).
pub fn blend(fg: (u8, u8, u8), bg: (u8, u8, u8), alpha: f32) -> (u8, u8, u8) {
    let a = alpha.clamp(0.0, 1.0);
    let r = (fg.0 as f32 * a + bg.0 as f32 * (1.0 - a)) as u8;
    let g = (fg.1 as f32 * a + bg.1 as f32 * (1.0 - a)) as u8;
    let b = (fg.2 as f32 * a + bg.2 as f32 * (1.0 - a)) as u8;
    (r, g, b)
}

/// CIE76 perceptual color distance in Lab space.
pub fn perceptual_distance(a: (u8, u8, u8), b: (u8, u8, u8)) -> f32 {
    fn srgb_to_linear(c: u8) -> f32 {
        let c = c as f32 / 255.0;
        if c <= 0.04045 {
            c / 12.92
        } else {
            ((c + 0.055) / 1.055).powf(2.4)
        }
    }

    fn rgb_to_xyz(r: u8, g: u8, b: u8) -> (f32, f32, f32) {
        let r = srgb_to_linear(r);
        let g = srgb_to_linear(g);
        let b = srgb_to_linear(b);
        let x = r * 0.4124 + g * 0.3576 + b * 0.1805;
        let y = r * 0.2126 + g * 0.7152 + b * 0.0722;
        let z = r * 0.0193 + g * 0.1192 + b * 0.9505;
        (x, y, z)
    }

    fn xyz_to_lab(x: f32, y: f32, z: f32) -> (f32, f32, f32) {
        let xr = x / 0.95047;
        let yr = y / 1.00000;
        let zr = z / 1.08883;
        fn f(t: f32) -> f32 {
            if t > 0.008856 {
                t.powf(1.0 / 3.0)
            } else {
                7.787 * t + 16.0 / 116.0
            }
        }
        let fx = f(xr);
        let fy = f(yr);
        let fz = f(zr);
        (116.0 * fy - 16.0, 500.0 * (fx - fy), 200.0 * (fy - fz))
    }

    let (x1, y1, z1) = rgb_to_xyz(a.0, a.1, a.2);
    let (x2, y2, z2) = rgb_to_xyz(b.0, b.1, b.2);
    let (l1, a1, b1) = xyz_to_lab(x1, y1, z1);
    let (l2, a2, b2) = xyz_to_lab(x2, y2, z2);
    let dl = l1 - l2;
    let da = a1 - a2;
    let db = b1 - b2;
    (dl * dl + da * da + db * db).sqrt()
}

/// Detect whether the active terminal advertises 24-bit TrueColor.
pub fn supports_truecolor() -> bool {
    if std::env::var_os("NO_COLOR").is_some() {
        return false;
    }
    std::env::var("COLORTERM")
        .ok()
        .is_some_and(|v| {
            let l = v.to_ascii_lowercase();
            l.contains("truecolor") || l.contains("24bit")
        })
}

/// Canonical Alex TUI accent colors (degrade gracefully on 16-color terminals).
pub fn accent_cyan() -> Color {
    if supports_truecolor() { Color::Rgb(217, 180, 90) } else { Color::Yellow }
}

pub fn accent_violet() -> Color {
    if supports_truecolor() { Color::Rgb(207, 148, 120) } else { Color::LightYellow }
}

pub fn muted_gray() -> Color {
    if supports_truecolor() { Color::Rgb(177, 168, 153) } else { Color::DarkGray }
}

/// Subtle shaded background for Codex-style borderless composer & user prompt rows.
pub fn surface_bg() -> Color {
    if supports_truecolor() { Color::Rgb(31, 28, 25) } else { Color::Reset }
}

/// Subtle hairline border / divider color.
pub fn hairline_gray() -> Color {
    if supports_truecolor() { Color::Rgb(59, 53, 47) } else { Color::DarkGray }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn blend_and_luminance_behave_accurately() {
        assert!(is_light((255, 255, 255)));
        assert!(!is_light((12, 14, 18)));
        assert_eq!(blend((200, 100, 0), (0, 100, 200), 0.5), (100, 100, 100));
        assert!(perceptual_distance((0, 0, 0), (255, 255, 255)) > 95.0);
        assert!(perceptual_distance((42, 42, 42), (42, 42, 42)) < 0.01);
    }
}
