//! Reading files in other users' homes from the root/SYSTEM agent.
//!
//! A user controls everything under their home, so a file there may be a
//! link to someone else's file, a pipe, a pty or a device. A file is read
//! only when it is reached without a link in its last name (anywhere on the
//! path on Windows, where each name is opened relative to the folder above it,
//! so a link partway is refused before anything past it is parsed), is a
//! regular file on a disk, and the open handle says
//! it belongs to the user whose home it is (or to root or an administrator
//! for machine-wide files). Every check runs on the opened handle.
//!
//! The one copy of these rules: `khandaq-ai`, `khandaq-software` and
//! `khandaq-network` all read users' files through here.

use std::fs;
use std::io::Read;
use std::path::{Path, PathBuf};

/// Who a file must belong to before it is read.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Owner {
    /// The account whose home this is: its SID (Windows) or uid (Unix).
    #[cfg(windows)]
    User(String),
    #[cfg(unix)]
    User(u32),
    /// Machine-wide files: root, SYSTEM, Administrators or TrustedInstaller.
    Machine,
    /// The account could not be determined: nothing of it is read.
    Unknown,
}

/// The owner a home's files must have. Windows takes the account SID from
/// `ProfileList` (the profile folder itself may belong to SYSTEM); Unix
/// takes the owner of the home folder.
pub fn owner_of_home(home: &Path) -> Owner {
    #[cfg(windows)]
    let id = super::windows::profile_sid(home);
    #[cfg(unix)]
    let id = {
        use std::os::unix::fs::MetadataExt;
        fs::metadata(home).ok().map(|m| m.uid())
    };
    #[cfg(not(any(windows, unix)))]
    let id: Option<u32> = None;
    id.map_or(Owner::Unknown, Owner::User)
}

/// Whether a path a user wrote (a config value) may be touched at all: an
/// absolute path on a local drive, with no `..`. On Windows only a drive
/// letter path (`C:\...`) passes: UNC (`\\host\share`), WebDAV, `\\?\` and
/// `\\.\` device paths would make the SYSTEM agent connect out (and send the
/// machine's credentials) or reach devices before any owner check. Pure:
/// no I/O happens here.
pub fn local_path(p: &Path) -> bool {
    use std::path::{Component, Prefix};
    let mut parts = p.components();
    let first_ok = if cfg!(windows) {
        matches!(parts.next(), Some(Component::Prefix(pre)) if matches!(pre.kind(), Prefix::Disk(_)))
            && matches!(parts.next(), Some(Component::RootDir))
    } else {
        matches!(parts.next(), Some(Component::RootDir))
    };
    first_ok && !p.components().any(|c| c == Component::ParentDir)
}

/// What reading one file found.
#[derive(Debug, PartialEq, Eq)]
pub enum Got {
    Bytes(Vec<u8>),
    /// A link or a special file where a plain file should be: not read.
    Link,
    /// Missing, too big, unreadable or belonging to someone else.
    Skip,
}

impl Got {
    /// The contents as UTF-8 text (a leading BOM removed), if read.
    pub fn text(self) -> Option<String> {
        match self {
            Got::Bytes(b) => String::from_utf8(b).ok().map(|s| s.strip_prefix('\u{feff}').map(str::to_string).unwrap_or(s)),
            _ => None,
        }
    }
}

/// Opens `path` for reading under the rules above.
#[cfg(windows)]
pub fn open_checked(path: &Path, owner: &Owner) -> Result<fs::File, Got> {
    use super::windows as w;
    // FILE_READ_DATA | FILE_READ_ATTRIBUTES | READ_CONTROL.
    const READ: u32 = 0x0001 | 0x0080 | 0x0002_0000;
    if *owner == Owner::Unknown || !local_path(path) {
        return Err(Got::Skip);
    }
    let path = PathBuf::from(path.to_string_lossy().replace('/', "\\"));
    // Opens each name relative to the folder above it, never through a
    // junction or link (one partway, even to a share, is never followed),
    // and the last name itself, never a link's target.
    let f = w::open_beneath(&path, READ, None).map_err(|e| if w::is_link_refused(&e) { Got::Link } else { Got::Skip })?;
    // A regular file on a disk whose real path is the one asked for.
    w::verify_file(&f, &path).map_err(|_| Got::Link)?;
    let sid = w::owner_sid(&f).map_err(|_| Got::Skip)?;
    let allowed = match owner {
        Owner::User(user) => *user == sid,
        _ => w::is_admin_sid(&sid),
    };
    if allowed { Ok(f) } else { Err(Got::Skip) }
}

/// Unix: `O_NOFOLLOW` refuses a link as the last name, `O_NOCTTY` keeps a pty
/// from becoming the agent's terminal, `O_NONBLOCK` keeps a FIFO from hanging
/// the scan. Links higher up are followed, on purpose: the last names are
/// fixed, users cannot make device nodes, the owner check on the open handle
/// stops other users' files, and unlike Windows a Unix path lookup never
/// connects to a network share by itself (a share is only reached through a
/// mount an administrator set up). Refusing them would also break the many homes and
/// project folders that are themselves links (`/home` → `/data/home`).
#[cfg(unix)]
pub fn open_checked(path: &Path, owner: &Owner) -> Result<fs::File, Got> {
    use std::os::unix::fs::{MetadataExt, OpenOptionsExt};
    #[cfg(target_os = "linux")]
    const FLAGS: (i32, i32, i32, i32) = (0o4000, 0o400, 0o400000, 40);
    // macOS and the BSDs: O_NONBLOCK, O_NOCTTY, O_NOFOLLOW, ELOOP.
    #[cfg(not(target_os = "linux"))]
    const FLAGS: (i32, i32, i32, i32) = (0x0004, 0x20000, 0x0100, 62);
    let (nonblock, noctty, nofollow, eloop) = FLAGS;
    let uid = match owner {
        Owner::User(uid) => *uid,
        Owner::Machine => 0,
        Owner::Unknown => return Err(Got::Skip),
    };
    if !local_path(path) {
        return Err(Got::Skip);
    }
    let f = fs::OpenOptions::new()
        .read(true)
        .custom_flags(nonblock | noctty | nofollow)
        .open(path)
        .map_err(|e| if e.raw_os_error() == Some(eloop) { Got::Link } else { Got::Skip })?;
    let m = f.metadata().map_err(|_| Got::Skip)?;
    if !m.is_file() {
        return Err(Got::Link);
    }
    if m.uid() == uid { Ok(f) } else { Err(Got::Skip) }
}

#[cfg(not(any(windows, unix)))]
pub fn open_checked(_path: &Path, _owner: &Owner) -> Result<fs::File, Got> {
    Err(Got::Skip)
}

/// Reads a file [`open_checked`] allows, if it is at most `max` bytes.
pub fn read_checked(path: &Path, owner: &Owner, max: u64) -> Got {
    let f = match open_checked(path, owner) {
        Ok(f) => f,
        Err(r) => return r,
    };
    if f.metadata().map_or(true, |m| m.len() > max) {
        return Got::Skip;
    }
    let mut bytes = Vec::new();
    // `take` also caps a file that grows while it is read.
    match f.take(max + 1).read_to_end(&mut bytes) {
        Ok(n) if n as u64 <= max => Got::Bytes(bytes),
        _ => Got::Skip,
    }
}

/// [`read_checked`] as text, `None` for anything not read.
pub fn read_text(path: &Path, owner: &Owner, max: u64) -> Option<String> {
    read_checked(path, owner, max).text()
}

/// Whether a folder may be listed: a real folder (not itself a link or
/// junction; on Windows no link anywhere on the path) owned by `owner`, or
/// by root or an administrator for machine-wide folders. Entries are never
/// followed (`DirEntry::file_type` does not follow links).
#[cfg(windows)]
pub fn dir_checked(dir: &Path, owner: &Owner) -> bool {
    use super::windows as w;
    let dir = PathBuf::from(dir.to_string_lossy().replace('/', "\\"));
    if !local_path(&dir) {
        return false;
    }
    let Ok(sid) = w::open_dir_beneath(&dir).and_then(|d| w::verify_dir(&d, &dir).and_then(|()| w::owner_sid(&d))) else { return false };
    match owner {
        Owner::User(user) => *user == sid,
        Owner::Machine => w::is_admin_sid(&sid),
        Owner::Unknown => false,
    }
}

/// Unix: as on Windows, but a link higher up the path is followed.
/// shortcut: checked by path, then listed by path; a swap in between could
/// only show another folder's names, never contents.
#[cfg(unix)]
pub fn dir_checked(dir: &Path, owner: &Owner) -> bool {
    use std::os::unix::fs::MetadataExt;
    let uid = match owner {
        Owner::User(uid) => *uid,
        Owner::Machine => 0,
        Owner::Unknown => return false,
    };
    local_path(dir) && fs::symlink_metadata(dir).is_ok_and(|m| m.file_type().is_dir() && m.uid() == uid)
}

#[cfg(not(any(windows, unix)))]
pub fn dir_checked(_dir: &Path, _owner: &Owner) -> bool {
    false
}

/// A person's home folder.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Home {
    /// The folder name (the account name on Linux and macOS).
    pub name: String,
    pub path: PathBuf,
    pub owner: Owner,
}

/// Every home folder this process can list (all of them as root/SYSTEM):
/// `C:\Users\*`, `/Users/*`, `/home/*` and `/root`, plus the current one.
pub fn homes() -> Vec<Home> {
    let mut paths: Vec<PathBuf> = Vec::new();
    let (root, skip): (Option<PathBuf>, &[&str]) = if cfg!(windows) {
        (
            std::env::var_os("PUBLIC").map(PathBuf::from).and_then(|p| p.parent().map(Path::to_path_buf)),
            &["public", "default", "default user", "all users"],
        )
    } else if cfg!(target_os = "macos") {
        (Some(PathBuf::from("/Users")), &["shared"])
    } else {
        (Some(PathBuf::from("/home")), &[])
    };
    if let Some(Ok(rd)) = root.map(fs::read_dir) {
        for e in rd.flatten() {
            let name = e.file_name().to_string_lossy().to_lowercase();
            if !skip.contains(&name.as_str()) && e.file_type().is_ok_and(|t| t.is_dir()) && fs::read_dir(e.path()).is_ok() {
                paths.push(e.path());
            }
        }
    }
    if cfg!(target_os = "linux") && fs::read_dir("/root").is_ok() {
        paths.push(PathBuf::from("/root"));
    }
    if let Some(h) = std::env::var_os(if cfg!(windows) { "USERPROFILE" } else { "HOME" }) {
        paths.push(PathBuf::from(h));
    }
    // SYSTEM's own profile (the agent's USERPROFILE on Windows) is not a person.
    paths.retain(|h| !h.file_name().is_some_and(|n| n.eq_ignore_ascii_case("systemprofile")));
    paths.sort();
    paths.dedup();
    paths
        .into_iter()
        .map(|path| Home {
            name: path.file_name().map(|n| n.to_string_lossy().into_owned()).unwrap_or_default(),
            owner: owner_of_home(&path),
            path,
        })
        .collect()
}

#[cfg(test)]
mod path_tests {
    use super::*;

    #[test]
    fn only_local_absolute_paths() {
        for bad in [
            r"\\example.invalid\share\p",
            r"\\example.invalid@SSL\DavWWWRoot\p",
            r"\\?\UNC\example.invalid\s\p",
            "relative/p",
            "/home/a/../b",
        ] {
            assert!(!local_path(Path::new(bad)), "{bad}");
        }
        #[cfg(windows)]
        {
            assert!(local_path(Path::new(r"C:\Users\a\x")));
            for bad in [r"\\?\C:\Users\a", r"\\.\pipe\x", r"\\?\GLOBALROOT\Device\x", r"C:relative", r"\Users\a"] {
                assert!(!local_path(Path::new(bad)), "{bad}");
            }
        }
        #[cfg(unix)]
        assert!(local_path(Path::new("/home/a/x")));
        // The readers refuse them before any I/O.
        assert_eq!(read_checked(Path::new(r"\\example.invalid\share\p"), &Owner::Machine, 10), Got::Skip);
        assert!(!dir_checked(Path::new(r"\\example.invalid\share\p"), &Owner::Machine));
    }
}

#[cfg(all(test, unix))]
mod tests {
    use super::*;

    #[test]
    fn reads_own_plain_files_only() {
        let dir = std::env::temp_dir().join(format!("khandaq-userfile-{}", std::process::id()));
        let _ = fs::remove_dir_all(&dir);
        fs::create_dir_all(&dir).unwrap();
        let file = dir.join("a.conf");
        fs::write(&file, "hello").unwrap();
        std::os::unix::fs::symlink(&file, dir.join("link")).unwrap();
        let me = owner_of_home(&dir);
        assert_eq!(read_text(&file, &me, 100).as_deref(), Some("hello"));
        assert_eq!(read_checked(&file, &me, 3), Got::Skip, "too big");
        assert_eq!(read_checked(&dir.join("link"), &me, 100), Got::Link);
        assert_eq!(read_checked(&file, &Owner::Unknown, 100), Got::Skip);
        assert!(dir_checked(&dir, &me));
        assert!(!dir_checked(&dir.join("link"), &me));
        let _ = fs::remove_dir_all(&dir);
    }
}

#[cfg(all(test, windows))]
mod tests {
    use super::*;

    #[test]
    fn reads_own_plain_files_only() {
        let dir = std::env::temp_dir().join(format!("khandaq-userfile-{}", std::process::id()));
        let _ = fs::remove_dir_all(&dir);
        fs::create_dir_all(&dir).unwrap();
        let file = dir.join("a.conf");
        fs::write(&file, "\u{feff}hello").unwrap();
        let f = super::super::windows::open_no_follow(&file, 0x0002_0000).unwrap();
        let me = Owner::User(super::super::windows::owner_sid(&f).unwrap());
        drop(f);
        assert_eq!(read_text(&file, &me, 100).as_deref(), Some("hello"));
        assert_eq!(read_checked(&file, &me, 3), Got::Skip, "too big");
        assert_eq!(read_checked(&file, &Owner::Unknown, 100), Got::Skip);
        // A junction anywhere on the path is refused, even to the user's own file,
        // and so is one to a system folder.
        let link = dir.join("link");
        fs::create_dir(&link).unwrap();
        super::super::windows::set_mount_point(&link, &dir).unwrap();
        assert!(link.join("a.conf").exists());
        assert_eq!(read_checked(&link.join("a.conf"), &me, 100), Got::Link);
        assert_eq!(read_checked(&link, &me, 100), Got::Link, "a junction as the last name");
        let sys = dir.join("sys");
        fs::create_dir(&sys).unwrap();
        super::super::windows::set_mount_point(&sys, Path::new(&std::env::var("SystemRoot").unwrap_or_else(|_| r"C:\Windows".into())))
            .unwrap();
        assert_eq!(read_checked(&sys.join("win.ini"), &me, 1 << 20), Got::Link);
        // Partway along a longer path, and for folders too.
        fs::create_dir_all(dir.join("deep").join("er")).unwrap();
        fs::write(dir.join("deep").join("er").join("b.conf"), "x").unwrap();
        assert_eq!(read_checked(&link.join("deep").join("er").join("b.conf"), &me, 100), Got::Link);
        assert_eq!(read_text(&dir.join("deep").join("er").join("b.conf"), &me, 100).as_deref(), Some("x"));
        assert!(dir_checked(&dir.join("deep").join("er"), &me));
        assert!(!dir_checked(&link.join("deep").join("er"), &me));
        assert!(!dir_checked(&link, &me));
        // A directory symbolic link partway (needs Developer Mode or admin to make; skipped without).
        let sym = dir.join("sym");
        if std::os::windows::fs::symlink_dir(&dir, &sym).is_ok() {
            assert!(sym.join("deep").join("er").join("b.conf").exists());
            assert_eq!(read_checked(&sym.join("deep").join("er").join("b.conf"), &me, 100), Got::Link);
            assert!(!dir_checked(&sym.join("deep"), &me));
            let _ = fs::remove_dir(&sym);
        }
        let _ = fs::remove_dir(&link);
        let _ = fs::remove_dir(&sys);
        let _ = fs::remove_dir_all(&dir);
    }
}
