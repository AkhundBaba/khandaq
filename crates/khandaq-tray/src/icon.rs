//! Tray icons drawn in code, after `design/logo/kit/tray`: the Strata symbol
//! (its 16 px cut, snapped to whole pixels at every size) in one neutral ink,
//! with the state as a badge in a cut-out bottom-right corner. Safe has no
//! badge; at risk is ▲, critical ●, offline/unknown ○ with a dimmed mark, so the
//! state never rests on colour alone (the tooltip says it in words too).

use khandaq_core::Verdict;

/// Sizes trays ask for: 16 px at 100 % up to 48 px at 300 % (Windows), and the
/// set a StatusNotifierItem host picks from. Windows draws at its exact small-icon size instead.
#[cfg_attr(windows, allow(dead_code))]
pub const SIZES: [u32; 5] = [16, 20, 24, 32, 48];

/// Icon state.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Light {
    Green,
    Amber,
    Red,
    Grey,
}

impl Light {
    pub fn for_verdict(v: Option<Verdict>) -> Self {
        match v {
            Some(Verdict::Safe) => Light::Green,
            Some(Verdict::AtRisk) => Light::Amber,
            Some(Verdict::Critical) => Light::Red,
            // Like offline: the hollow "we don't know" state, named by the verdict word.
            Some(Verdict::Incomplete) | None => Light::Grey,
        }
    }

    /// (mark, badge) colours from the kit; `dark` is a dark taskbar or panel.
    fn colours(self, dark: bool) -> ([u8; 3], [u8; 3]) {
        let ink = if dark { [0xe8, 0xed, 0xf2] } else { [0x2b, 0x2a, 0x25] };
        match (self, dark) {
            (Light::Green, _) => (ink, ink),
            (Light::Amber, true) => (ink, [0xd9, 0xa4, 0x42]),
            (Light::Amber, false) => (ink, [0x87, 0x5a, 0x00]),
            (Light::Red, true) => (ink, [0xe5, 0x48, 0x4d]),
            (Light::Red, false) => (ink, [0xbf, 0x29, 0x30]),
            (Light::Grey, true) => ([0x5c, 0x6b, 0x7a], [0x5c, 0x6b, 0x7a]),
            (Light::Grey, false) => ([0x8a, 0x85, 0x79], [0x8a, 0x85, 0x79]),
        }
    }

    /// Whether a point (16-grid units) is inside the badge shape.
    fn badge(self, x: f32, y: f32) -> bool {
        let d = ((x - 13.0).powi(2) + (y - 13.0).powi(2)).sqrt();
        match self {
            Light::Green => false,
            // ▲ with its apex at (13, 10) and base 10..16 on y = 16.
            Light::Amber => y <= 16.0 && (x - 13.0).abs() * 2.0 <= y - 10.0,
            Light::Red => d <= 3.0,
            Light::Grey => (d - 2.5).abs() <= 0.5,
        }
    }
}

/// The 16 px cut of the symbol: four layers, the trench narrowing downwards,
/// the floor whole. (x0, y0, x1, y1) on the 16 grid.
const LAYERS: [(u32, u32, u32, u32); 7] =
    [(1, 1, 6, 4), (10, 1, 15, 4), (1, 5, 7, 8), (9, 5, 15, 8), (1, 9, 7, 12), (9, 9, 15, 12), (1, 13, 15, 16)];

/// Where the badge corner starts, on the 16 grid; badged icons clear the mark from there.
const CORNER: u32 = 9;

/// `size`x`size` RGBA pixels for `light` on a dark (`dark`) or light taskbar.
pub fn rgba(light: Light, size: u32, dark: bool) -> Vec<u8> {
    let snap = |c: u32| (c as f32 * size as f32 / 16.0).round() as u32;
    let (ink, badge) = light.colours(dark);
    let corner = if light == Light::Green { size } else { snap(CORNER) };
    let mut px = Vec::with_capacity((size * size * 4) as usize);
    for y in 0..size {
        for x in 0..size {
            let (rgb, cover) = if x >= corner && y >= corner {
                // Badge: 4x4 supersampled, so its edges stay anti-aliased.
                let hits = (0..16)
                    .filter(|i| {
                        let sx = (x as f32 + (i % 4) as f32 / 4.0 + 0.125) * 16.0 / size as f32;
                        let sy = (y as f32 + (i / 4) as f32 / 4.0 + 0.125) * 16.0 / size as f32;
                        light.badge(sx, sy)
                    })
                    .count();
                (badge, hits as f32 / 16.0)
            } else {
                let on = LAYERS.iter().any(|&(x0, y0, x1, y1)| (snap(x0)..snap(x1)).contains(&x) && (snap(y0)..snap(y1)).contains(&y));
                (ink, if on { 1.0 } else { 0.0 })
            };
            px.extend_from_slice(&[rgb[0], rgb[1], rgb[2], (cover * 255.0).round() as u8]);
        }
    }
    px
}

#[cfg(test)]
mod tests {
    use super::*;

    fn at(px: &[u8], size: u32, x: u32, y: u32) -> [u8; 4] {
        let i = ((y * size + x) * 4) as usize;
        [px[i], px[i + 1], px[i + 2], px[i + 3]]
    }

    #[test]
    fn every_size_is_square_rgba_with_a_clear_top_left() {
        for size in SIZES {
            for light in [Light::Green, Light::Amber, Light::Red, Light::Grey] {
                let px = rgba(light, size, true);
                assert_eq!(px.len(), (size * size * 4) as usize);
                assert_eq!(px[3], 0, "corner transparent at {size}");
            }
        }
    }

    #[test]
    fn badge_sits_in_the_corner_and_leaves_the_mark_alone() {
        for size in SIZES {
            for dark in [true, false] {
                let safe = rgba(Light::Green, size, dark);
                let corner = (CORNER as f32 * size as f32 / 16.0).round() as u32;
                for light in [Light::Amber, Light::Red] {
                    let px = rgba(light, size, dark);
                    let (_, badge) = light.colours(dark);
                    // Badge centre (13, 13) on the 16 grid: opaque badge colour.
                    let c = size * 13 / 16;
                    assert_eq!(at(&px, size, c, c), [badge[0], badge[1], badge[2], 255], "{light:?} at {size}");
                    for y in 0..size {
                        for x in 0..size {
                            if x < corner || y < corner {
                                assert_eq!(at(&px, size, x, y), at(&safe, size, x, y), "mark changed at {x},{y} ({size})");
                            }
                        }
                    }
                    // The cut-out keeps the floor layer out of the corner.
                    assert_eq!(at(&px, size, corner, size - 1)[3], 0, "floor cut at {size}");
                }
            }
        }
    }

    #[test]
    fn safe_is_the_bare_mark_and_offline_is_hollow() {
        let safe = rgba(Light::Green, 16, false);
        assert_eq!(at(&safe, 16, 14, 14), [0x2b, 0x2a, 0x25, 255], "floor layer runs into the corner");
        let off = rgba(Light::Grey, 32, true);
        assert_eq!(at(&off, 32, 26, 26)[3], 0, "ring centre is empty");
        assert_eq!(at(&off, 32, 2, 2), [0x5c, 0x6b, 0x7a, 255], "mark is dimmed");
    }
}
