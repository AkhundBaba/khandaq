//! File and Authenticode (PE image) SHA-256 hashes of a driver file.
//!
//! The Authenticode hash covers the image without the parts a signature
//! changes: the optional header's CheckSum, the certificate-table directory
//! entry and the certificate table itself. A driver re-signed by a different
//! certificate keeps the same Authenticode hash, which is why LOLDrivers lists
//! both. Parsing is bounds-checked; anything malformed simply yields no
//! Authenticode hash.

use sha2::{Digest, Sha256};

fn hex(bytes: &[u8]) -> String {
    bytes.iter().map(|b| format!("{b:02x}")).collect()
}

pub fn sha256(data: &[u8]) -> String {
    hex(&Sha256::digest(data))
}

fn u16_at(d: &[u8], at: usize) -> Option<u16> {
    Some(u16::from_le_bytes(d.get(at..at + 2)?.try_into().ok()?))
}

fn u32_at(d: &[u8], at: usize) -> Option<u32> {
    Some(u32::from_le_bytes(d.get(at..at + 4)?.try_into().ok()?))
}

/// Offsets of the CheckSum field, the security directory entry, and the
/// certificate table `(offset, size)`.
fn layout(d: &[u8]) -> Option<(usize, usize, usize, usize)> {
    if d.get(0..2)? != b"MZ" {
        return None;
    }
    let pe = u32_at(d, 0x3c)? as usize;
    if d.get(pe..pe + 4)? != b"PE\0\0" {
        return None;
    }
    let opt = pe + 24;
    let dirs = match u16_at(d, opt)? {
        0x10b => opt + 96,
        0x20b => opt + 112,
        _ => return None,
    };
    let checksum = opt + 64;
    let security = dirs + 4 * 8;
    let cert_off = u32_at(d, security)? as usize;
    let cert_size = u32_at(d, security + 4)? as usize;
    if security + 8 > d.len() || (cert_size > 0 && cert_off.checked_add(cert_size)? > d.len()) || (cert_size > 0 && cert_off < security + 8)
    {
        return None;
    }
    Some((checksum, security, cert_off, cert_size))
}

/// The Authenticode SHA-256 of a PE image, or `None` when it does not parse.
pub fn authentihash(d: &[u8]) -> Option<String> {
    let (checksum, security, cert_off, cert_size) = layout(d)?;
    let mut h = Sha256::new();
    h.update(&d[..checksum]);
    h.update(&d[checksum + 4..security]);
    if cert_size == 0 {
        h.update(&d[security + 8..]);
    } else {
        h.update(&d[security + 8..cert_off]);
        h.update(&d[cert_off + cert_size..]);
    }
    Some(hex(&h.finalize()))
}

#[cfg(test)]
mod tests {
    use super::*;

    /// A minimal PE32+ header with a certificate table at the end.
    fn image(cert: &[u8]) -> Vec<u8> {
        let mut d = vec![0u8; 0x200];
        d[0..2].copy_from_slice(b"MZ");
        d[0x3c..0x40].copy_from_slice(&0x80u32.to_le_bytes());
        d[0x80..0x84].copy_from_slice(b"PE\0\0");
        let opt = 0x80 + 24;
        d[opt..opt + 2].copy_from_slice(&0x20bu16.to_le_bytes());
        let security = opt + 112 + 32;
        d[security..security + 4].copy_from_slice(&0x200u32.to_le_bytes());
        d[security + 4..security + 8].copy_from_slice(&(cert.len() as u32).to_le_bytes());
        d.extend_from_slice(cert);
        d
    }

    #[test]
    fn signature_parts_do_not_change_the_hash() {
        let a = image(b"signature one");
        let mut b = image(b"another, longer signature blob");
        // A different checksum too.
        let opt = 0x80 + 24;
        b[opt + 64] = 0x7f;
        assert_eq!(authentihash(&a), authentihash(&b));
        assert_ne!(sha256(&a), sha256(&b));
        let mut c = image(b"signature one");
        c[0x150] = 1; // code/header byte
        assert_ne!(authentihash(&a), authentihash(&c));
    }

    #[test]
    fn malformed_images_have_no_authentihash() {
        assert_eq!(authentihash(b"not a PE"), None);
        let mut d = image(b"x");
        d.truncate(0x100);
        assert_eq!(authentihash(&d), None);
        assert_eq!(sha256(b"abc"), "ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad");
    }
}
