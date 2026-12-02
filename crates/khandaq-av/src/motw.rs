//! Mark of the Web: the `Zone.Identifier` stream Windows browsers, mail and
//! chat apps attach to downloaded files. `ZoneId=3` is the Internet and 4
//! Restricted sites. Files carrying it are scanned first by the file watch,
//! and a MOTW-bypass container (ISO, VHD, 7z) carrying it is flagged when it
//! holds programs or scripts.
//!
//! macOS has the same idea: browsers, mail and chat apps put a
//! `com.apple.quarantine` extended attribute on what they download
//! ("0083;6630c6ab;Safari;<uuid>": flags, time, the app, an event id), and
//! Gatekeeper checks such files on first open. A file carrying it counts as
//! zone 3 (the Internet), so it is treated exactly like a MOTW file.
//!
//! Linux has no system-wide mark; Chrome, Chromium, `wget --xattr` and
//! `curl --xattr` record the download's address in `user.xdg.origin.url`
//! (`crate::linux::origin`), and a web address there counts as zone 3 too.

use std::path::Path;

/// `ZoneId` from a `Zone.Identifier` stream's text.
pub fn parse_zone(text: &str) -> Option<u8> {
    text.lines().find_map(|l| l.trim().strip_prefix("ZoneId=")).and_then(|v| v.trim().parse().ok())
}

/// The zone a macOS quarantine attribute stands for.
pub const QUARANTINE_ZONE: u8 = 3;

/// The downloading app from a `com.apple.quarantine` value, or `None` when
/// the value is not one (macOS writes `flags;hex time;agent;uuid`).
pub fn parse_quarantine(value: &[u8]) -> Option<String> {
    let text = std::str::from_utf8(value).ok()?.trim_end_matches('\0');
    let mut parts = text.split(';');
    let flags = parts.next()?;
    if flags.is_empty() || flags.len() > 8 || !flags.bytes().all(|b| b.is_ascii_hexdigit()) {
        return None;
    }
    let _time = parts.next()?;
    Some(parts.next().unwrap_or("").to_string())
}

/// The file's zone, when it has a Mark of the Web (Windows), a quarantine
/// attribute (macOS) or a web origin attribute (Linux).
pub fn zone(path: &Path) -> Option<u8> {
    #[cfg(windows)]
    {
        zone_identifier(path)
    }
    #[cfg(target_os = "macos")]
    {
        quarantine(path).map(|_| QUARANTINE_ZONE)
    }
    #[cfg(target_os = "linux")]
    {
        crate::linux::origin::zone(path)
    }
    #[cfg(not(any(windows, target_os = "macos", target_os = "linux")))]
    {
        let _ = path;
        None
    }
}

/// The app that downloaded `path`, from its quarantine attribute (macOS).
#[cfg(target_os = "macos")]
pub fn quarantine(path: &Path) -> Option<String> {
    use std::os::unix::ffi::OsStrExt;
    let c_path = std::ffi::CString::new(path.as_os_str().as_bytes()).ok()?;
    let name = c"com.apple.quarantine";
    let mut buf = [0u8; 512];
    // SAFETY: both strings are NUL-terminated and `buf` is as long as we say.
    // XATTR_NOFOLLOW: a link's target is scanned under its own path.
    let n = unsafe { libc::getxattr(c_path.as_ptr(), name.as_ptr(), buf.as_mut_ptr().cast(), buf.len(), 0, libc::XATTR_NOFOLLOW) };
    if n <= 0 {
        return None;
    }
    parse_quarantine(&buf[..n as usize])
}

#[cfg(windows)]
fn zone_identifier(path: &Path) -> Option<u8> {
    let mut ads = path.as_os_str().to_owned();
    ads.push(":Zone.Identifier");
    let text = std::fs::read(Path::new(&ads)).ok()?;
    parse_zone(&String::from_utf8_lossy(&text))
}

/// Downloaded from the internet or a restricted site.
pub fn from_internet(path: &Path) -> bool {
    zone(path).is_some_and(|z| z >= 3)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn parses_zone_identifier() {
        assert_eq!(parse_zone("[ZoneTransfer]\r\nZoneId=3\r\nReferrerUrl=https://example.invalid/\r\n"), Some(3));
        assert_eq!(parse_zone("[ZoneTransfer]\nZoneId=4"), Some(4));
        assert_eq!(parse_zone("garbage"), None);
    }

    #[test]
    fn parses_quarantine_attribute() {
        assert_eq!(parse_quarantine(b"0083;6630c6ab;Safari;8E7A4C1B-1C0D-4B67-9C5E-7F0A3D2B1E9F"), Some("Safari".into()));
        assert_eq!(parse_quarantine(b"0081;66f0a1b2;Google Chrome;"), Some("Google Chrome".into()));
        assert_eq!(parse_quarantine(b"01c1;66f0a1b2;\0"), Some(String::new()));
        assert_eq!(parse_quarantine(b"not a value"), None);
        assert_eq!(parse_quarantine(b""), None);
        assert_eq!(parse_quarantine(&[0xff, 0xfe]), None);
    }

    #[test]
    #[cfg(windows)]
    fn reads_the_alternate_data_stream() {
        let dir = tempfile::tempdir().unwrap();
        let p = dir.path().join("download.zip");
        std::fs::write(&p, b"x").unwrap();
        assert_eq!(zone(&p), None);
        let mut ads = p.as_os_str().to_owned();
        ads.push(":Zone.Identifier");
        std::fs::write(Path::new(&ads), "[ZoneTransfer]\r\nZoneId=3\r\n").unwrap();
        assert_eq!(zone(&p), Some(3));
        assert!(from_internet(&p));
    }
}
