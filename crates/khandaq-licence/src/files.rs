//! Detached Ed25519 signatures for release files (`SHA256SUMS-*.txt`).
//!
//! Same key format and tool as licences (`khandaq-licence keygen`), but a
//! different key: the release-file key signs what we publish, the licence
//! key signs licences, and neither can stand in for the other because the
//! signed message starts with its own domain string.
//!
//! The signature file `<file>.sig`:
//!
//! ```text
//! # Al-Khandaq release signature (Ed25519), key 1a2b3c4d, for SHA256SUMS-windows.txt
//! KQF1.<base64url signature>
//! ```
//!
//! The signed message is `khandaq-release-file-v1\0<file name>\0<SHA-256 of
//! the file>`: renaming a signed file, or moving a signature to another file,
//! breaks it. Public keys live in `packaging/keys/release-files.pub` (one
//! standard-base64 key per line, `#` comments), never in this repository's
//! licence key files.

use base64::Engine as _;
use base64::engine::general_purpose::URL_SAFE_NO_PAD;
use ring::signature::{ED25519, UnparsedPublicKey};

use crate::{Error, PublicKey, SigningKey, normalize};

const DOMAIN: &[u8] = b"khandaq-release-file-v1\0";
pub const SIG_PREFIX: &str = "KQF1";

fn message(file_name: &str, contents: &[u8]) -> Vec<u8> {
    let digest = ring::digest::digest(&ring::digest::SHA256, contents);
    [DOMAIN, file_name.as_bytes(), b"\0", digest.as_ref()].concat()
}

/// The text of `<file>.sig` for a file called `file_name` holding `contents`.
pub fn sign(key: &SigningKey, file_name: &str, contents: &[u8]) -> String {
    let sig = key.pair.sign(&message(file_name, contents));
    format!(
        "# Al-Khandaq release signature (Ed25519), key {}, for {file_name}\n{SIG_PREFIX}.{}\n",
        key.public().id(),
        URL_SAFE_NO_PAD.encode(sig.as_ref())
    )
}

/// Checks a `.sig` text against `keys`; returns the key that signed it.
pub fn verify<'k>(keys: &'k [PublicKey], file_name: &str, contents: &[u8], sig_text: &str) -> Result<&'k PublicKey, Error> {
    let line = normalize(sig_text);
    let sig = line
        .strip_prefix(SIG_PREFIX)
        .and_then(|s| s.strip_prefix('.'))
        .ok_or(Error::Format("not a release signature (expected a KQF1 line)"))?;
    let sig = URL_SAFE_NO_PAD.decode(sig).map_err(|_| Error::Format("the signature is damaged"))?;
    let msg = message(file_name, contents);
    keys.iter().find(|k| UnparsedPublicKey::new(&ED25519, &k.bytes).verify(&msg, &sig).is_ok()).ok_or(Error::Signature)
}

/// Public keys from a `.pub` file text: one standard-base64 key per line.
pub fn parse_keys(text: &str) -> Vec<PublicKey> {
    text.lines().map(str::trim).filter(|l| !l.is_empty() && !l.starts_with('#')).filter_map(|l| PublicKey::from_base64(l, false)).collect()
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_signature_checks_out_and_nothing_else_does() {
        let (key, _) = SigningKey::generate().unwrap();
        let (other, _) = SigningKey::generate().unwrap();
        let keys = parse_keys(&format!("# release files\n{}\n", key.public().to_base64()));
        assert_eq!(keys.len(), 1);
        let sums = b"abc  AlKhandaq-1.0.0-x64.msi\n";
        let sig = sign(&key, "SHA256SUMS-windows.txt", sums);
        assert!(sig.contains(&key.public().id()));
        assert!(verify(&keys, "SHA256SUMS-windows.txt", sums, &sig).is_ok());
        // Changed contents, another name, another key: refused.
        assert!(verify(&keys, "SHA256SUMS-windows.txt", b"abd  AlKhandaq-1.0.0-x64.msi\n", &sig).is_err());
        assert!(verify(&keys, "SHA256SUMS-linux.txt", sums, &sig).is_err());
        assert!(verify(&keys, "SHA256SUMS-windows.txt", sums, &sign(&other, "SHA256SUMS-windows.txt", sums)).is_err());
        assert!(verify(&keys, "SHA256SUMS-windows.txt", sums, "KQF1.!!").is_err());
    }

    #[test]
    fn a_licence_signature_is_not_a_file_signature() {
        let key = crate::development_signer();
        let keys = vec![key.public()];
        let licence: crate::Licence =
            serde_json::from_str(r#"{"id":"a","licensee":"x","issued":"2026-01-01T00:00:00Z","expires":"2027-01-01T00:00:00Z"}"#).unwrap();
        let licence = key.sign(&licence);
        let sig_part = licence.rsplit('.').next().unwrap();
        assert!(verify(&keys, "f", b"", &format!("KQF1.{sig_part}")).is_err());
    }
}
