//! Linux's download mark: the `user.xdg.origin.url` extended attribute from
//! the freedesktop.org "Common Extended Attributes" list. Chrome, Chromium
//! and the browsers built on them set it on every download, as do
//! `wget --xattr` and `curl --xattr`; Firefox and most mail and chat apps do
//! not, so a missing mark says nothing. A file whose origin is a web or FTP
//! address counts as zone 3 (the Internet), exactly like a Windows MOTW file.
//!
//! Only user attributes on file systems that keep them (ext4, btrfs, xfs,
//! tmpfs on recent kernels) are read; links are not followed.

use std::path::Path;

use crate::motw::QUARANTINE_ZONE as INTERNET_ZONE;

pub const ORIGIN_ATTR: &str = "user.xdg.origin.url";

/// The zone an origin URL stands for: the Internet for `http(s)` and `ftp`,
/// nothing for local or unknown schemes (`file:`, `data:`, blank).
pub fn zone_of(url: &[u8]) -> Option<u8> {
    let url = std::str::from_utf8(url).ok()?.trim_end_matches('\0').trim();
    let scheme = url.split_once(':')?.0.to_ascii_lowercase();
    matches!(scheme.as_str(), "http" | "https" | "ftp" | "ftps").then_some(INTERNET_ZONE)
}

/// The origin URL of `path`, if it carries one.
pub fn origin(path: &Path) -> Option<Vec<u8>> {
    use std::os::unix::ffi::OsStrExt;
    let c_path = std::ffi::CString::new(path.as_os_str().as_bytes()).ok()?;
    let name = std::ffi::CString::new(ORIGIN_ATTR).ok()?;
    let mut buf = vec![0u8; 4096];
    // SAFETY: both strings are NUL-terminated and `buf` is as long as we say.
    // lgetxattr: a link's target is scanned under its own path.
    let n = unsafe { libc::lgetxattr(c_path.as_ptr(), name.as_ptr(), buf.as_mut_ptr().cast(), buf.len()) };
    if n <= 0 {
        return None;
    }
    buf.truncate(n as usize);
    Some(buf)
}

/// The file's zone from its origin attribute.
pub fn zone(path: &Path) -> Option<u8> {
    origin(path).and_then(|url| zone_of(&url))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn web_origins_are_the_internet() {
        assert_eq!(zone_of(b"https://dl.example.invalid/setup.sh"), Some(3));
        assert_eq!(zone_of(b"HTTP://example.invalid/a.deb\0"), Some(3));
        assert_eq!(zone_of(b"ftp://mirror.example.invalid/x.tar.gz"), Some(3));
        assert_eq!(zone_of(b"file:///home/a/b.sh"), None);
        assert_eq!(zone_of(b"data:text/plain,hi"), None);
        assert_eq!(zone_of(b""), None);
        assert_eq!(zone_of(b"no scheme"), None);
        assert_eq!(zone_of(&[0xff, 0xfe]), None);
    }

    /// Writes the attribute as Chrome does and reads it back through
    /// `motw::zone`. Skipped where the temp file system keeps no user
    /// attributes (old tmpfs).
    #[test]
    fn reads_the_attribute_chrome_writes() {
        use std::os::unix::ffi::OsStrExt;
        let dir = tempfile::tempdir().unwrap();
        let p = dir.path().join("download.AppImage");
        std::fs::write(&p, b"x").unwrap();
        assert_eq!(crate::motw::zone(&p), None);
        let c_path = std::ffi::CString::new(p.as_os_str().as_bytes()).unwrap();
        let name = std::ffi::CString::new(ORIGIN_ATTR).unwrap();
        let url = b"https://example.invalid/download.AppImage";
        // SAFETY: NUL-terminated strings and a buffer of the given length.
        let set = unsafe { libc::setxattr(c_path.as_ptr(), name.as_ptr(), url.as_ptr().cast(), url.len(), 0) };
        if set != 0 {
            eprintln!("skipped: {} keeps no user attributes ({})", dir.path().display(), std::io::Error::last_os_error());
            return;
        }
        assert_eq!(crate::motw::zone(&p), Some(3));
        assert!(crate::motw::from_internet(&p));
    }
}
