//! Detection text built into the program (YARA rules, Sigma rules, the
//! Sysmon config) is stored scrambled and unscrambled in memory when used.
//!
//! Stored as plain text, those patterns sat inside our own executables, so
//! our own rules matched our own programs and our installer: the antivirus
//! quarantined Al-Khandaq itself. Scanners keep their signature databases
//! encoded for the same reason. This is not a secret, only a way to keep the
//! bytes from matching; the rules themselves stay readable in `rules/`.

/// Varies the mask along the data so no run of equal bytes stays readable.
const KEY: [u8; 16] = *b"\x5a\xc3\x17\x9e\x41\xd8\x2b\xf0\x6e\x93\x05\xb4\x7c\x29\xe1\x48";

const fn mask(i: usize) -> u8 {
    KEY[i % KEY.len()] ^ (i as u8).wrapping_mul(31) ^ ((i >> 8) as u8)
}

/// Scrambles `src` at compile time (see [`hidden!`]).
pub const fn scramble<const N: usize>(src: &[u8; N]) -> [u8; N] {
    let mut out = [0u8; N];
    let mut i = 0;
    while i < N {
        out[i] = src[i] ^ mask(i);
        i += 1;
    }
    out
}

/// The text [`scramble`] stored. The files are UTF-8 (checked by the tests).
pub fn reveal(data: &[u8]) -> String {
    let bytes: Vec<u8> = data.iter().enumerate().map(|(i, b)| b ^ mask(i)).collect();
    String::from_utf8(bytes).expect("embedded detection text is UTF-8")
}

/// `include_str!` that leaves only scrambled bytes in the binary; the path
/// is relative to the file using the macro. Read it back with [`reveal`].
#[macro_export]
macro_rules! hidden {
    ($path:literal) => {{
        const DATA: &[u8] = &$crate::hidden::scramble(include_bytes!($path));
        DATA
    }};
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn round_trip_and_nothing_readable_left() {
        let text = "vssadmin delete shadows /all /quiet\nrecoveryenabled no";
        let mut src = [0u8; 54];
        src.copy_from_slice(text.as_bytes());
        let stored = scramble(&src);
        assert_eq!(reveal(&stored), text);
        let stored = String::from_utf8_lossy(&stored).to_lowercase();
        assert!(!stored.contains("vssadmin") && !stored.contains("shadows") && !stored.contains("recovery"));
    }
}
