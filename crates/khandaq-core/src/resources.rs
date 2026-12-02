//! Whether the file behind a stored detection still exists.

use std::io::ErrorKind;
use std::path::Path;

/// Evidence key set to `"true"` on findings about a detection record whose
/// file no longer exists (Low Warn, not a standing threat).
pub const FILE_GONE: &str = "file_gone";

/// Whether `path` is positively gone. Anything uncertain is `false`: no
/// access, a relative path, or a drive or share that is not there at the
/// moment (an unplugged USB stick says nothing about the file on it).
pub fn file_is_gone(path: &Path) -> bool {
    match std::fs::symlink_metadata(path) {
        Err(e) if matches!(e.kind(), ErrorKind::NotFound | ErrorKind::NotADirectory) => {
            path.is_absolute() && path.ancestors().last().is_some_and(Path::exists)
        }
        _ => false,
    }
}

/// The file a Defender `file:_` resource names, without any archive member
/// (`file:_C:\a.zip->b.exe`). `None` for every other resource type.
pub fn defender_file(resource: &str) -> Option<&Path> {
    let rest = resource.get(..6).filter(|p| p.eq_ignore_ascii_case("file:_")).map(|_| &resource[6..])?;
    let path = rest.split("->").next().unwrap_or(rest).trim();
    (!path.is_empty()).then(|| Path::new(path))
}

/// True only when there is at least one resource and every one is a `file:_`
/// resource that `gone` confirms. AMSI, command-line and unknown resources
/// have no file to check, so a single one of them keeps the answer `false`.
pub fn all_files_gone<'a>(resources: impl IntoIterator<Item = &'a String>, gone: &dyn Fn(&Path) -> bool) -> bool {
    let mut any = false;
    for r in resources {
        match defender_file(r) {
            Some(path) if gone(path) => any = true,
            _ => return false,
        }
    }
    any
}

#[cfg(test)]
mod tests {
    use super::*;

    fn all(v: &[&str], gone: bool) -> bool {
        let v: Vec<String> = v.iter().map(ToString::to_string).collect();
        all_files_gone(&v, &|_| gone)
    }

    #[test]
    fn only_file_resources_can_be_gone() {
        assert!(all(&[r"file:_C:\a.exe", r"FILE:_C:\b.zip->c.exe"], true));
        assert!(!all(&[r"file:_C:\a.exe"], false));
        assert!(!all(&[], true), "nothing to check");
        for other in ["amsi:_powershell.exe", "CmdLine:_bash -c x", "process:_pid:4", "webfile:_C:\\x|http://y", "something:_new"] {
            assert!(!all(&[other], true), "{other}");
            assert!(!all(&[r"file:_C:\a.exe", other], true), "mixed with {other}");
        }
    }

    #[test]
    fn an_archive_member_is_judged_by_its_archive() {
        assert_eq!(defender_file(r"file:_C:\a.zip->b.exe"), Some(Path::new(r"C:\a.zip")));
        assert_eq!(defender_file("file:_"), None);
    }

    #[test]
    fn gone_needs_a_reachable_root() {
        let dir = std::env::temp_dir();
        let dir = std::path::absolute(dir).unwrap();
        assert!(file_is_gone(&dir.join("kq-no-such-file-here").join("x.bin")));
        assert!(!file_is_gone(&dir));
        assert!(!file_is_gone(Path::new("relative-and-missing.bin")));
        if cfg!(windows) {
            assert!(!file_is_gone(Path::new(r"\\no-such-server.invalid\share\x.bin")), "an offline share is not proof");
        }
    }
}
