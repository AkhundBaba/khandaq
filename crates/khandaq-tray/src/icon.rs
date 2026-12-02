//! Tray icons drawn in code: an anti-aliased filled disc in the verdict colour.

use khandaq_core::Verdict;

pub const SIZE: u32 = 32;

/// Icon colour state.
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

    fn rgb(self) -> [u8; 3] {
        match self {
            Light::Green => [0x2e, 0xa0, 0x43],
            Light::Amber => [0xf0, 0xa2, 0x02],
            Light::Red => [0xd1, 0x24, 0x2f],
            Light::Grey => [0x8c, 0x8c, 0x8c],
        }
    }
}

/// `SIZE`x`SIZE` RGBA pixels: a disc with a darker rim on a transparent background.
pub fn rgba(light: Light) -> Vec<u8> {
    let [r, g, b] = light.rgb();
    let c = SIZE as f32 / 2.0;
    let radius = c - 1.0;
    let mut px = Vec::with_capacity((SIZE * SIZE * 4) as usize);
    for y in 0..SIZE {
        for x in 0..SIZE {
            let d = ((x as f32 + 0.5 - c).powi(2) + (y as f32 + 0.5 - c).powi(2)).sqrt();
            let alpha = (radius - d + 0.5).clamp(0.0, 1.0);
            let rim = if d > radius - 2.5 { 0.7 } else { 1.0 };
            let shade = |v: u8| (v as f32 * rim) as u8;
            px.extend_from_slice(&[shade(r), shade(g), shade(b), (alpha * 255.0) as u8]);
        }
    }
    px
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn disc_is_opaque_in_the_middle_and_clear_in_the_corner() {
        let px = rgba(Light::Red);
        assert_eq!(px.len(), (SIZE * SIZE * 4) as usize);
        assert_eq!(px[3], 0, "corner transparent");
        let mid = ((SIZE / 2 * SIZE + SIZE / 2) * 4) as usize;
        assert_eq!(&px[mid..mid + 4], &[0xd1, 0x24, 0x2f, 255]);
    }
}
