// Shared by build.rs and the library (included with `include!`): how many
// key lines a `keys/*` file has, and the release-build refusals.

/// The non-comment, non-empty lines of a `.pub` text (each should be a key).
pub fn key_lines(text: &str) -> usize {
    text.lines().map(str::trim).filter(|l| !l.is_empty() && !l.starts_with('#')).count()
}

/// Why a release build must stop, or `None` when every file has a key.
/// `files`: (path as shown, text).
pub fn missing_keys_error(files: &[(&str, &str)]) -> Option<String> {
    let empty: Vec<&str> = files.iter().filter(|(_, t)| key_lines(t) == 0).map(|(p, _)| *p).collect();
    if empty.is_empty() {
        return None;
    }
    Some(format!(
        "release build refused: no update key in {}. Without them, self-update and the content feed stay off \
         in this build. Add the public keys from the offline key ceremony (packaging/UPDATES.md, \"Roles and \
         keys\"), or unset KHANDAQ_RELEASE_BUILD for a development build.",
        empty.join(" and ")
    ))
}

/// 64 lower-case hex digits.
pub fn is_thumbprint(s: &str) -> bool {
    s.len() == 64 && s.bytes().all(|b| b.is_ascii_digit() || (b'a'..=b'f').contains(&b))
}

/// Why a Windows release build must stop: no Authenticode publisher pinned.
pub fn missing_thumbprint_error(path: &str, text: &str) -> Option<String> {
    let ok = text
        .lines()
        .map(|l| l.trim().to_ascii_lowercase().replace([' ', ':'], ""))
        .filter(|l| !l.is_empty() && !l.starts_with('#'))
        .any(|l| is_thumbprint(&l));
    if ok {
        return None;
    }
    Some(format!(
        "release build refused: no Authenticode publisher thumbprint in {path}. Release builds refuse every Windows \
         update package that is not signed by a pinned certificate. Add the SHA-256 thumbprint of the code-signing \
         certificate (packaging/UPDATES.md, \"Package signatures\"), or unset KHANDAQ_RELEASE_BUILD for a development build."
    ))
}
