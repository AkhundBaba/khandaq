//! With `KHANDAQ_RELEASE_BUILD=1` (the release workflow and packaging), the
//! build fails when any update key file has no key (`keys/release.pub`,
//! `content.pub`, `timestamp.pub`, `recovery.pub`), and, for a Windows
//! target, when `keys/authenticode.sha256` pins no publisher certificate: a
//! release without them can never update itself or its detection content.

include!("src/keycheck.rs");

const KEY_FILES: [&str; 4] = ["release.pub", "content.pub", "timestamp.pub", "recovery.pub"];

fn main() {
    for f in KEY_FILES {
        println!("cargo:rerun-if-changed=keys/{f}");
    }
    println!("cargo:rerun-if-changed=keys/authenticode.sha256");
    println!("cargo:rerun-if-changed=src/keycheck.rs");
    println!("cargo:rerun-if-env-changed=KHANDAQ_RELEASE_BUILD");
    if std::env::var("KHANDAQ_RELEASE_BUILD").is_ok_and(|v| v == "1") {
        let read = |p: &str| std::fs::read_to_string(format!("keys/{p}")).unwrap_or_default();
        let texts: Vec<(String, String)> = KEY_FILES.iter().map(|f| (format!("crates/khandaq-update/keys/{f}"), read(f))).collect();
        let files: Vec<(&str, &str)> = texts.iter().map(|(p, t)| (p.as_str(), t.as_str())).collect();
        if let Some(e) = missing_keys_error(&files) {
            panic!("{e}");
        }
        let windows = std::env::var("CARGO_CFG_TARGET_OS").is_ok_and(|os| os == "windows");
        if windows && let Some(e) = missing_thumbprint_error("crates/khandaq-update/keys/authenticode.sha256", &read("authenticode.sha256"))
        {
            panic!("{e}");
        }
    }
}
