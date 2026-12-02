//! The public keys the agent trusts for licences.
//!
//! - `keys/release.pub`: Akhund Baba's release licence keys, one standard
//!   base64 Ed25519 public key per line (`#` starts a comment). Release builds
//!   trust only these. List more than one while rotating to a new key; remove
//!   a key only when every licence it signed has expired. The packaging
//!   scripts refuse to build while the file has no key.
//! - `keys/dev.pub`: the legacy development public key, trusted by ordinary debug
//!   builds only. Tests and `dev-key` builds use a process-local generated key
//!   instead, with no private fixture file. Ordinary release builds trust neither.
//!
//! These keys are separate from the update-signing key (`packaging/UPDATES.md`):
//! a leaked licence key must never be able to sign an update.

use crate::PublicKey;

const RELEASE: &str = include_str!("../keys/release.pub");
#[cfg(any(not(feature = "dev-key"), test))]
const DEVELOPMENT: &str = include_str!("../keys/dev.pub");

fn parse(text: &str, development: bool) -> Vec<PublicKey> {
    text.lines()
        .map(str::trim)
        .filter(|l| !l.is_empty() && !l.starts_with('#'))
        .filter_map(|l| PublicKey::from_base64(l, development))
        .collect()
}

/// The release keys from `keys/release.pub`.
pub fn release() -> Vec<PublicKey> {
    parse(RELEASE, false)
}

/// The test key in test/`dev-key` builds, otherwise the legacy development public key.
pub fn development() -> PublicKey {
    #[cfg(any(test, feature = "dev-key"))]
    {
        let mut key = crate::development_signer().public();
        key.development = true;
        key
    }
    #[cfg(not(any(test, feature = "dev-key")))]
    {
        parse(DEVELOPMENT, true).pop().expect("keys/dev.pub holds a key")
    }
}

/// Does this build trust the development key?
pub const fn trusts_development() -> bool {
    cfg!(any(debug_assertions, test, feature = "dev-key"))
}

/// Every key this build accepts licences from.
pub fn trusted() -> Vec<PublicKey> {
    let mut keys = release();
    if trusts_development() {
        keys.push(development());
    }
    keys
}

#[cfg(test)]
mod tests {
    use super::*;

    /// A typo in a key file would silently drop that key.
    #[test]
    fn every_key_line_parses() {
        for (text, dev) in [(RELEASE, false), (DEVELOPMENT, true)] {
            let lines = text.lines().map(str::trim).filter(|l| !l.is_empty() && !l.starts_with('#')).count();
            assert_eq!(parse(text, dev).len(), lines, "a line in keys/*.pub is not a base64 Ed25519 key");
        }
    }

    #[test]
    fn the_development_key_is_never_a_release_key() {
        let dev = development().to_base64();
        assert!(release().iter().all(|k| k.to_base64() != dev));
    }
}
