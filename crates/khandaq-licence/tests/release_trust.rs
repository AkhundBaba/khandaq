//! Runs against the ordinary library, without the unit-test cfg on that library.
//! Run separately with `cargo test -p khandaq-licence --release --test release_trust`.
#![cfg(not(feature = "dev-key"))]

use khandaq_licence::{Licence, SigningKey, keys, verify_trusted};

#[test]
fn an_untrusted_generated_key_cannot_issue_a_trusted_licence() {
    let (signer, _) = SigningKey::generate().unwrap();
    let licence: Licence = serde_json::from_str(
        r#"{"id":"test","licensee":"Synthetic organisation","issued":"2026-01-01T00:00:00Z","expires":"2027-01-01T00:00:00Z"}"#,
    )
    .unwrap();
    assert!(verify_trusted(&signer.sign(&licence)).is_err());
}

#[test]
fn ordinary_release_builds_trust_only_release_keys() {
    if !cfg!(debug_assertions) {
        assert!(!keys::trusts_development());
        assert_eq!(keys::trusted(), keys::release());
        assert!(!keys::trusted().contains(&keys::development()));
    }
}
