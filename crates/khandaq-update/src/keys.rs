//! The update keys and the package publisher pinned in the binary.
//!
//! - `keys/release.pub`: release-update keys (agent packages).
//! - `keys/content.pub`: content keys (the daily bundle).
//! - `keys/timestamp.pub`: the online timestamp keys (both kinds).
//! - `keys/recovery.pub`: recovery keys; they only sign key-rotation
//!   statements (retire or reset a role), never a manifest or timestamp.
//! - `keys/authenticode.sha256`: SHA-256 thumbprints of the Authenticode
//!   leaf certificates that may sign Windows packages.
//!
//! One standard-base64 Ed25519 public key (or one 64-hex thumbprint) per
//! line, `#` comments. These are separate from the licence keys
//! (`khandaq-licence/keys`) and the release-file key
//! (`packaging/keys/release-files.pub`): each signs one thing, and every
//! signed message starts with its own domain string. Private halves live
//! offline (the timestamp key in CI); tests generate throwaway keys at run
//! time and nothing private is ever committed for updates.

use khandaq_licence::PublicKey;

use crate::Role;

mod keycheck {
    #![allow(dead_code)]
    include!("keycheck.rs");
}

const RELEASE: &str = include_str!("../keys/release.pub");
const CONTENT: &str = include_str!("../keys/content.pub");
const TIMESTAMP: &str = include_str!("../keys/timestamp.pub");
const RECOVERY: &str = include_str!("../keys/recovery.pub");
const AUTHENTICODE: &str = include_str!("../keys/authenticode.sha256");

/// Public keys from a `.pub` text.
pub fn parse(text: &str) -> Vec<PublicKey> {
    text.lines().map(str::trim).filter(|l| !l.is_empty() && !l.starts_with('#')).filter_map(|l| PublicKey::from_base64(l, false)).collect()
}

/// The keys compiled into this build for `role`.
pub fn pinned(role: Role) -> Vec<PublicKey> {
    parse(match role {
        Role::Release => RELEASE,
        Role::Content => CONTENT,
        Role::Timestamp => TIMESTAMP,
    })
}

/// The recovery keys compiled into this build.
pub fn recovery() -> Vec<PublicKey> {
    parse(RECOVERY)
}

/// Lower-case SHA-256 thumbprints from an `authenticode.sha256` text.
pub fn parse_thumbprints(text: &str) -> Vec<String> {
    text.lines()
        .map(|l| l.trim().to_ascii_lowercase().replace([' ', ':'], ""))
        .filter(|l| !l.is_empty() && !l.starts_with('#'))
        .filter(|l| keycheck::is_thumbprint(l))
        .collect()
}

/// The Authenticode leaf-certificate thumbprints Windows packages must
/// carry. Empty until the owner has a code-signing certificate: release
/// builds then refuse every Windows package (see `publisher_pinned`).
pub fn publisher_thumbprints() -> Vec<String> {
    parse_thumbprints(AUTHENTICODE)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn release_build_check_names_each_empty_key_file() {
        use keycheck::missing_keys_error;
        let key = "# comment
AAAA
";
        let none = "# Empty until the offline key is made

";
        assert_eq!(missing_keys_error(&[("release.pub", key), ("content.pub", key)]), None);
        let e = missing_keys_error(&[("release.pub", none), ("content.pub", key)]).unwrap();
        assert!(e.contains("release.pub") && !e.contains("content.pub"), "{e}");
        let e = missing_keys_error(&[("release.pub", none), ("content.pub", none)]).unwrap();
        assert!(e.contains("release.pub and content.pub") && e.contains("KHANDAQ_RELEASE_BUILD"), "{e}");
    }

    #[test]
    fn release_build_check_wants_a_publisher_thumbprint() {
        use keycheck::missing_thumbprint_error;
        let e = missing_thumbprint_error("authenticode.sha256", "# none yet\n").unwrap();
        assert!(e.contains("authenticode.sha256") && e.contains("certificate"), "{e}");
        assert!(missing_thumbprint_error("a", &format!("{}\n", "ab".repeat(32))).is_none());
        assert!(missing_thumbprint_error("a", "not-hex\n").is_some(), "a bad line is no thumbprint");
        assert_eq!(parse_thumbprints(&format!("# c\n{}\nzz\n", "AB:".repeat(31) + "AB")), vec!["ab".repeat(32)]);
    }

    #[test]
    fn every_key_line_parses_and_roles_never_share_a_key() {
        for text in [RELEASE, CONTENT, TIMESTAMP, RECOVERY] {
            let lines = text.lines().map(str::trim).filter(|l| !l.is_empty() && !l.starts_with('#')).count();
            assert_eq!(parse(text).len(), lines, "a line in keys/*.pub is not a base64 Ed25519 key");
        }
        let all: Vec<Vec<PublicKey>> = vec![pinned(Role::Release), pinned(Role::Content), pinned(Role::Timestamp), recovery()];
        for (i, a) in all.iter().enumerate() {
            for b in &all[i + 1..] {
                assert!(a.iter().all(|k| !b.contains(k)), "a key is pinned in two roles");
            }
        }
        let licence = khandaq_licence::keys::release();
        assert!(all.iter().flatten().all(|k| !licence.contains(k)), "an update key is also a licence key");
        let lines = AUTHENTICODE.lines().map(str::trim).filter(|l| !l.is_empty() && !l.starts_with('#')).count();
        assert_eq!(publisher_thumbprints().len(), lines, "a line in keys/authenticode.sha256 is not a SHA-256 thumbprint");
    }
}
