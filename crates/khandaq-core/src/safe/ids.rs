//! Package ids that end up on a command line run as SYSTEM or root. Each
//! validator accepts only what its package manager allows, and nothing that
//! starts with `-` or contains whitespace, so an id can never become an option.

/// Debian package name (Policy 5.6.1), optionally with `:arch`.
pub fn dpkg_package(id: &str) -> bool {
    let (name, arch) = match id.split_once(':') {
        Some((n, a)) => (n, Some(a)),
        None => (id, None),
    };
    let name_ok = name.len() >= 2
        && name.len() <= 128
        && name.starts_with(|c: char| c.is_ascii_lowercase() || c.is_ascii_digit())
        && name.bytes().all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || matches!(b, b'+' | b'-' | b'.'));
    let arch_ok = arch.is_none_or(|a| {
        !a.is_empty()
            && a.len() <= 32
            && a.starts_with(|c: char| c.is_ascii_lowercase() || c.is_ascii_digit())
            && a.bytes().all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || b == b'-')
    });
    name_ok && arch_ok
}

/// Snap name (lowercase letters, digits and single inner hyphens, at least one
/// letter, at most 40), optionally with an `_instance` key.
pub fn snap_name(id: &str) -> bool {
    let (name, key) = match id.split_once('_') {
        Some((n, k)) => (n, Some(k)),
        None => (id, None),
    };
    let name_ok = !name.is_empty()
        && name.len() <= 40
        && name.bytes().all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || b == b'-')
        && name.bytes().any(|b| b.is_ascii_lowercase())
        && !name.starts_with('-')
        && !name.ends_with('-')
        && !name.contains("--");
    let key_ok = key.is_none_or(|k| !k.is_empty() && k.len() <= 10 && k.bytes().all(|b| b.is_ascii_lowercase() || b.is_ascii_digit()));
    name_ok && key_ok
}

/// Flatpak application id: at least three dot-separated elements, each
/// `[A-Za-z_][A-Za-z0-9_-]*`, at most 255 bytes.
pub fn flatpak_app(id: &str) -> bool {
    let parts: Vec<&str> = id.split('.').collect();
    id.len() <= 255
        && parts.len() >= 3
        && parts.iter().all(|p| {
            p.starts_with(|c: char| c.is_ascii_alphabetic() || c == '_')
                && p.bytes().all(|b| b.is_ascii_alphanumeric() || b == b'_' || b == b'-')
        })
}

/// winget package id, e.g. `Mozilla.Firefox`, `Microsoft.VCRedist.2015+.x64`,
/// `Notepad++.Notepad++` or a Store id such as `9NBLGGH4NNS1`.
pub fn winget_id(id: &str) -> bool {
    id.len() <= 128
        && id.starts_with(|c: char| c.is_ascii_alphanumeric())
        && id.bytes().all(|b| b.is_ascii_alphanumeric() || matches!(b, b'.' | b'_' | b'+' | b'-'))
}

/// MSI product code: `{XXXXXXXX-XXXX-XXXX-XXXX-XXXXXXXXXXXX}` in hex.
pub fn msi_product_code(code: &str) -> bool {
    let Some(inner) = code.strip_prefix('{').and_then(|c| c.strip_suffix('}')) else { return false };
    let groups: Vec<&str> = inner.split('-').collect();
    groups.len() == 5 && groups.iter().zip([8, 4, 4, 4, 12]).all(|(g, n)| g.len() == n && g.bytes().all(|b| b.is_ascii_hexdigit()))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn dpkg() {
        for ok in ["anydesk", "xrdp", "libc6:amd64", "g++", "libstdc++6", "teamviewer-host", "0ad"] {
            assert!(dpkg_package(ok), "{ok}");
        }
        for bad in ["", "a", "-y", "--purge", "Anydesk", "anydesk foo", "x;rm", "anydesk:", "a:-x", "pkg\n"] {
            assert!(!dpkg_package(bad), "{bad:?}");
        }
    }

    #[test]
    fn snap() {
        for ok in ["anydesk", "remmina", "core24", "teamviewer-host", "lxd_test"] {
            assert!(snap_name(ok), "{ok}");
        }
        for bad in ["", "-a", "a-", "a--b", "Anydesk", "1234", "a b", "--purge", "a_", "a_B"] {
            assert!(!snap_name(bad), "{bad:?}");
        }
    }

    #[test]
    fn flatpak() {
        for ok in ["com.anydesk.Anydesk", "org.remmina.Remmina", "com.rustdesk.RustDesk", "io.github.some_app.App-Name"] {
            assert!(flatpak_app(ok), "{ok}");
        }
        for bad in
            ["com.anydesk.Anydesk --all --delete-data", "--all", "com.anydesk", "com..x", "com.1x.y", "-com.a.b", "com.a.b/x86_64", ""]
        {
            assert!(!flatpak_app(bad), "{bad:?}");
        }
    }

    #[test]
    fn winget() {
        for ok in ["Mozilla.Firefox", "7zip.7zip", "Microsoft.VCRedist.2015+.x86", "Notepad++.Notepad++", "9NBLGGH4NNS1"] {
            assert!(winget_id(ok), "{ok}");
        }
        for bad in ["", "-h", "--all", "a b", "a;b", "\"x\"", "a\\b"] {
            assert!(!winget_id(bad), "{bad:?}");
        }
    }

    #[test]
    fn product_codes() {
        assert!(msi_product_code("{6E1B3C4A-1111-2222-3333-444455556666}"));
        assert!(!msi_product_code("{6E1B3C4A-1111}"));
        assert!(!msi_product_code("6E1B3C4A-1111-2222-3333-444455556666"));
        assert!(!msi_product_code("{6E1B3C4A-1111-2222-3333-44445555666G}"));
    }
}
