// SPDX-FileCopyrightText: 2026 MD Naved Raja Khan
// SPDX-License-Identifier: Apache-2.0

//! WCAG 2.1 luminance, contrast ratio calculation, and automatic contrast guard.

use crate::{Color, ThemePalette};

/// Compute WCAG 2.1 relative luminance (`0.0` = black, `1.0` = white) of an
/// sRGB color (ignoring alpha).
#[must_use]
pub fn relative_luminance(c: Color) -> f64 {
    let r = linearize(c.r);
    let g = linearize(c.g);
    let b = linearize(c.b);
    0.2126 * r + 0.7152 * g + 0.0722 * b
}

fn linearize(channel: u8) -> f64 {
    let v = f64::from(channel) / 255.0;
    if v <= 0.04045 {
        v / 12.92
    } else {
        ((v + 0.055) / 1.055).powf(2.4)
    }
}

/// Compute the WCAG 2.1 contrast ratio (`1.0..=21.0`) between `fg` and `bg`.
///
/// If `fg` is translucent (`fg.a < 255`), it is composited over `bg` first.
#[must_use]
pub fn contrast_ratio(fg: Color, bg: Color) -> f64 {
    let fg_eff = fg.composite_over(bg);
    let l1 = relative_luminance(fg_eff);
    let l2 = relative_luminance(bg);
    let (hi, lo) = if l1 >= l2 { (l1, l2) } else { (l2, l1) };
    (hi + 0.05) / (lo + 0.05)
}

/// Return `true` when `c` is perceptually dark (WCAG midpoint `L < 0.179`).
#[must_use]
pub fn is_dark(c: Color) -> bool {
    relative_luminance(c) < 0.179
}

/// Ensure `fg` meets at least `min_ratio` WCAG contrast against `bg`.
///
/// If `fg` already passes, it is returned untouched (composited if translucent).
/// Otherwise, its lightness in HSL space is shifted away from `bg` while
/// preserving hue and saturation; if saturation limits contrast at the extreme,
/// the color is blended toward pure white or black until `min_ratio` is met.
#[must_use]
pub fn ensure_contrast(fg: Color, bg: Color, min_ratio: f64) -> Color {
    let fg_eff = fg.composite_over(bg);
    if contrast_ratio(fg_eff, bg) >= min_ratio {
        return fg_eff;
    }

    let lighten = is_dark(bg);
    let (h, s, l) = rgb_to_hsl(fg_eff);

    // First check if pushing lightness all the way to the extreme (1.0 or 0.0)
    // reaches min_ratio in HSL space.
    let target_l = if lighten { 1.0 } else { 0.0 };
    let extreme = hsl_to_rgb(h, s, target_l);
    if contrast_ratio(extreme, bg) >= min_ratio {
        let mut lo = l;
        let mut hi = target_l;
        let mut best = extreme;
        for _ in 0..16 {
            let mid = 0.5 * (lo + hi);
            let cand = hsl_to_rgb(h, s, mid);
            if contrast_ratio(cand, bg) >= min_ratio {
                best = cand;
                hi = mid;
            } else {
                lo = mid;
            }
        }
        return best;
    }

    // Fallback: blend toward pure white (on dark bg) or pure black (on light bg).
    let pole = if lighten {
        Color::rgb(255, 255, 255)
    } else {
        Color::rgb(0, 0, 0)
    };
    let mut lo = 0.0_f64;
    let mut hi = 1.0_f64;
    let mut best = pole;
    for _ in 0..16 {
        let mid = 0.5 * (lo + hi);
        let cand = fg_eff.mix(pole, mid);
        if contrast_ratio(cand, bg) >= min_ratio {
            best = cand;
            hi = mid;
        } else {
            lo = mid;
        }
    }
    best
}

/// Repair any low-contrast foreground/background pairs in `palette` so an
/// imported theme is always readable in every pane.
pub fn enforce_palette_contrast(palette: &mut ThemePalette) {
    let surf = palette.bg_surface;
    let elev = palette.bg_elevated;
    let canvas = palette.bg_canvas;
    let sel = palette.bg_selection;
    let blk = palette.graph_block_bg;

    palette.text_primary = ensure_contrast(palette.text_primary, surf, 4.5);
    palette.text_primary = ensure_contrast(palette.text_primary, elev, 4.5);
    palette.text_primary = ensure_contrast(palette.text_primary, sel, 4.5);
    palette.text_primary = ensure_contrast(palette.text_primary, blk, 4.5);

    palette.text_secondary = ensure_contrast(palette.text_secondary, surf, 3.5);
    palette.text_secondary = ensure_contrast(palette.text_secondary, elev, 3.5);
    palette.text_muted = ensure_contrast(palette.text_muted, surf, 2.6);
    palette.accent_fg = ensure_contrast(palette.accent_fg, palette.accent, 4.5);

    // Primary disassembly and IR syntax tokens against surface.
    palette.syntax_mnem = ensure_contrast(palette.syntax_mnem, surf, 4.5);
    palette.syntax_flow = ensure_contrast(palette.syntax_flow, surf, 4.5);
    palette.syntax_ret = ensure_contrast(palette.syntax_ret, surf, 4.5);
    palette.syntax_reg = ensure_contrast(palette.syntax_reg, surf, 4.5);
    palette.syntax_imm = ensure_contrast(palette.syntax_imm, surf, 4.5);
    palette.syntax_sym = ensure_contrast(palette.syntax_sym, surf, 4.5);
    palette.syntax_string = ensure_contrast(palette.syntax_string, surf, 4.5);
    palette.syntax_ir_op = ensure_contrast(palette.syntax_ir_op, surf, 4.5);
    palette.syntax_ir_type = ensure_contrast(palette.syntax_ir_type, surf, 4.5);
    palette.syntax_mem = ensure_contrast(palette.syntax_mem, surf, 4.5);

    // Intentionally quieter metadata tokens still remain legible.
    palette.syntax_addr = ensure_contrast(palette.syntax_addr, surf, 3.0);
    palette.syntax_bytes = ensure_contrast(palette.syntax_bytes, surf, 3.0);
    palette.syntax_comment = ensure_contrast(palette.syntax_comment, surf, 3.0);

    // Graph edges against canvas.
    palette.graph_edge_true = ensure_contrast(palette.graph_edge_true, canvas, 3.0);
    palette.graph_edge_false = ensure_contrast(palette.graph_edge_false, canvas, 3.0);
    palette.graph_edge_uncond = ensure_contrast(palette.graph_edge_uncond, canvas, 3.0);
    palette.graph_edge_indirect = ensure_contrast(palette.graph_edge_indirect, canvas, 3.0);

    // Confidence & status badges against surface.
    palette.conf_certain = ensure_contrast(palette.conf_certain, surf, 3.5);
    palette.conf_high = ensure_contrast(palette.conf_high, surf, 3.5);
    palette.conf_medium = ensure_contrast(palette.conf_medium, surf, 3.5);
    palette.conf_low = ensure_contrast(palette.conf_low, surf, 3.5);
    palette.badge_info = ensure_contrast(palette.badge_info, surf, 3.5);
}

fn rgb_to_hsl(c: Color) -> (f64, f64, f64) {
    let r = f64::from(c.r) / 255.0;
    let g = f64::from(c.g) / 255.0;
    let b = f64::from(c.b) / 255.0;
    let max = r.max(g).max(b);
    let min = r.min(g).min(b);
    let l = 0.5 * (max + min);
    let d = max - min;
    if d < 1e-12 {
        return (0.0, 0.0, l);
    }
    let s = if l > 0.5 {
        d / (2.0 - max - min)
    } else {
        d / (max + min)
    };
    let mut h = if (max - r).abs() < 1e-12 {
        (g - b) / d + if g < b { 6.0 } else { 0.0 }
    } else if (max - g).abs() < 1e-12 {
        (b - r) / d + 2.0
    } else {
        (r - g) / d + 4.0
    };
    h /= 6.0;
    (h, s, l)
}

fn hsl_to_rgb(h: f64, s: f64, l: f64) -> Color {
    let h = h.rem_euclid(1.0);
    let s = s.clamp(0.0, 1.0);
    let l = l.clamp(0.0, 1.0);
    if s < 1e-12 {
        let v = (l * 255.0).round().clamp(0.0, 255.0) as u8;
        return Color::rgb(v, v, v);
    }
    let q = if l < 0.5 {
        l * (1.0 + s)
    } else {
        l + s - l * s
    };
    let p = 2.0 * l - q;
    let r = hue_to_rgb(p, q, h + 1.0 / 3.0);
    let g = hue_to_rgb(p, q, h);
    let b = hue_to_rgb(p, q, h - 1.0 / 3.0);
    Color::rgb(
        (r * 255.0).round().clamp(0.0, 255.0) as u8,
        (g * 255.0).round().clamp(0.0, 255.0) as u8,
        (b * 255.0).round().clamp(0.0, 255.0) as u8,
    )
}

fn hue_to_rgb(p: f64, q: f64, mut t: f64) -> f64 {
    if t < 0.0 {
        t += 1.0;
    }
    if t > 1.0 {
        t -= 1.0;
    }
    if t < 1.0 / 6.0 {
        p + (q - p) * 6.0 * t
    } else if t < 0.5 {
        q
    } else if t < 2.0 / 3.0 {
        p + (q - p) * (2.0 / 3.0 - t) * 6.0
    } else {
        p
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn black_white_ratio_is_21() {
        let ratio = contrast_ratio(Color::rgb(255, 255, 255), Color::rgb(0, 0, 0));
        assert!((ratio - 21.0).abs() < 1e-6);
    }

    #[test]
    fn ensure_contrast_fixes_unreadable_pair() {
        let bg = Color::rgb(0x12, 0x12, 0x12);
        let fg = Color::rgb(0x20, 0x22, 0x28);
        let fixed = ensure_contrast(fg, bg, 4.5);
        assert!(contrast_ratio(fixed, bg) >= 4.5);
    }

    #[test]
    fn ensure_contrast_preserves_passing_color() {
        let bg = Color::rgb(0x11, 0x15, 0x1d);
        let fg = Color::rgb(0x38, 0xbd, 0xf8);
        assert_eq!(ensure_contrast(fg, bg, 4.5), fg);
    }
}
