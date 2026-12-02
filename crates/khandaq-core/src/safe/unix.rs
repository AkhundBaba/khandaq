//! Absolute paths of system tools. Code running as root never finds a program
//! through `$PATH`: `sudo -E` or a hostile environment could put anything first.

use std::os::unix::fs::MetadataExt;
use std::path::PathBuf;

const SYSTEM_BIN_DIRS: &[&str] = &["/usr/bin", "/usr/sbin", "/bin", "/sbin"];

/// `name` from the fixed system folders, if it is a root-owned regular file
/// that neither group nor others can write.
pub fn system_binary(name: &str) -> Option<PathBuf> {
    if name.is_empty() || name.contains('/') {
        return None;
    }
    SYSTEM_BIN_DIRS.iter().map(|d| PathBuf::from(d).join(name)).find(|p| {
        // Follows /bin -> /usr/bin; every target is root-owned on Ubuntu.
        std::fs::metadata(p).is_ok_and(|m| m.is_file() && m.uid() == 0 && m.mode() & 0o022 == 0)
    })
}

/// True when the effective user is root.
pub fn is_root() -> bool {
    crate::platform::is_elevated()
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn finds_only_absolute_system_tools() {
        let sh = system_binary("sh").expect("sh is in /usr/bin or /bin");
        assert!(sh.is_absolute());
        assert!(system_binary("../bin/sh").is_none());
        assert!(system_binary("khandaq-no-such-tool").is_none());
        assert!(system_binary("").is_none());
    }
}
